"""Prometheus metrics for every CodeGuardian service.

`install(app, name)` adds a pure-ASGI middleware (works on FastAPI and plain Starlette, so on the
orchestrator, the A2A agents and the MCP servers alike) and a GET /metrics endpoint.

The HTTP metric names and labels follow the "FastAPI Observability" Grafana dashboard
(grafana.com dashboard 16110), so that dashboard works unchanged, one `app_name` per service:

    fastapi_app_info, fastapi_requests_total, fastapi_responses_total,
    fastapi_requests_duration_seconds (histogram), fastapi_exceptions_total, fastapi_requests_in_progress

Business metrics (recorded by the orchestrator when a scan finishes) use the `codeguardian_` prefix.
"""
from __future__ import annotations

import re
import time

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

INFO = Gauge("fastapi_app_info", "FastAPI application information.", ["app_name"])
REQUESTS = Counter("fastapi_requests_total", "Total count of requests by method and path.",
                   ["method", "path", "app_name"])
RESPONSES = Counter("fastapi_responses_total", "Total count of responses by method, path and status codes.",
                    ["method", "path", "status_code", "app_name"])
DURATION = Histogram("fastapi_requests_duration_seconds", "Histogram of requests processing time by path (in seconds).",
                     ["method", "path", "app_name"],
                     buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120))
EXCEPTIONS = Counter("fastapi_exceptions_total", "Total count of exceptions raised by path and exception type.",
                     ["method", "path", "exception_type", "app_name"])
IN_PROGRESS = Gauge("fastapi_requests_in_progress", "Gauge of requests by method and path currently being processed.",
                    ["method", "path", "app_name"])

# ---- business metrics (orchestrator)
SCANS = Counter("codeguardian_scans_total", "Scans finished, by mode and final status.", ["mode", "status"])
PR_DECISIONS = Counter("codeguardian_pr_decisions_total", "PR gate decisions.", ["decision"])
SCAN_DURATION = Histogram("codeguardian_scan_duration_seconds", "End-to-end scan duration.", ["mode"],
                          buckets=(5, 15, 30, 60, 90, 120, 180, 300, 600, 900))
FINDINGS = Counter("codeguardian_findings_total", "Validated findings reported, by severity.", ["severity"])
LLM_TOKENS = Counter("codeguardian_llm_tokens_total", "LLM tokens used by scans.")

_ID_SEGMENT = re.compile(r"^(?=.*\d)[A-Za-z0-9._-]{6,}$")


def normalise_path(path: str) -> str:
    """Keep label cardinality bounded: id-like segments (scan ids, SHAs, numbers) become {id}."""
    parts = [("{id}" if (_ID_SEGMENT.match(p) or p.isdigit()) else p) for p in path.split("/")]
    return "/".join(parts)[:120] or "/"


class PrometheusMiddleware:
    def __init__(self, app, app_name: str):
        self.app = app
        self.app_name = app_name

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        method, path = scope.get("method", "GET"), normalise_path(scope.get("path", "/"))
        labels = (method, path, self.app_name)
        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        IN_PROGRESS.labels(*labels).inc()
        REQUESTS.labels(*labels).inc()
        start = time.perf_counter()
        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            EXCEPTIONS.labels(method, path, type(exc).__name__, self.app_name).inc()
            raise
        finally:
            DURATION.labels(*labels).observe(time.perf_counter() - start)
            RESPONSES.labels(method, path, str(status["code"]), self.app_name).inc()
            IN_PROGRESS.labels(*labels).dec()


async def metrics_endpoint(_request):
    from starlette.responses import Response

    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def install(app, app_name: str):
    """Instrument a FastAPI/Starlette app and expose GET /metrics."""
    INFO.labels(app_name).set(1)
    app.add_middleware(PrometheusMiddleware, app_name=app_name)
    app.add_route("/metrics", metrics_endpoint, methods=["GET"])
    return app


def record_scan(mode: str, status: str, duration_s: float, decision: str | None, counts: dict | None,
                tokens: float | None) -> None:
    """Called when a scan run finishes. status=None means a resumed run: only its tokens are added."""
    if status:
        SCANS.labels(mode or "full", status).inc()
        SCAN_DURATION.labels(mode or "full").observe(max(duration_s or 0, 0))
    if decision:
        PR_DECISIONS.labels(decision).inc()
    for sev, n in (counts or {}).items():
        if n:
            FINDINGS.labels(sev).inc(n)
    if tokens:
        LLM_TOKENS.inc(tokens)
