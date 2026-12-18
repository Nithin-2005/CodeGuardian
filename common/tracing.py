"""Distributed tracing with OpenTelemetry (observability: traces).

Every service exports spans over OTLP/HTTP to the collector named by OTEL_EXPORTER_OTLP_ENDPOINT
(Jaeger in docker compose). When that variable is not set, the OpenTelemetry API is a no-op, so
local runs and tests need nothing.

How one scan becomes one trace:
  * the orchestrator starts a root span `scan` (runner) and one child span per LangGraph node;
  * A2A calls (`A2A scanner-agent.scan_files`) and MCP tool calls (`MCP repo.read_file`) are spans;
  * httpx is instrumented, so the W3C `traceparent` header travels on every A2A/MCP HTTP request,
    and the callee's ASGI middleware continues the same trace in its own container;
  * every JSON log line carries trace_id/span_id (common.logging), so Kibana links logs to traces.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.trace import Link, Status, StatusCode

SERVICE = os.environ.get("OTEL_SERVICE_NAME", "")
_enabled = False


def enabled() -> bool:
    return _enabled


def setup(service_name: str) -> bool:
    """Configure the tracer provider once per process. Returns True when spans are exported."""
    global _enabled, SERVICE
    if not SERVICE:
        SERVICE = service_name
    if _enabled or not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return _enabled
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({
            "service.name": SERVICE,
            "service.namespace": "codeguardian",
            "deployment.environment": os.environ.get("DEPLOY_ENV", "local-compose"),
        }))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        trace.set_tracer_provider(provider)
        HTTPXClientInstrumentor().instrument()  # outgoing A2A / MCP / Azure OpenAI calls + traceparent header
        _enabled = True
    except Exception as exc:  # pragma: no cover - tracing must never break the app
        import logging

        logging.getLogger("codeguardian").warning(f"tracing disabled: {exc}")
    return _enabled


def install(app, service_name: str):
    """Trace every incoming HTTP request of a FastAPI/Starlette app (continues upstream traces)
    and write one JSON access line per request, inside the request's span (so it has the trace id)."""
    from .logging import AccessLogMiddleware

    app.add_middleware(AccessLogMiddleware)  # added first = runs inside the OpenTelemetry middleware
    if setup(service_name):
        from opentelemetry.instrumentation.asgi import OpenTelemetryMiddleware

        app.add_middleware(OpenTelemetryMiddleware, excluded_urls="health,metrics,agent-card.json,agent.json",
                           exclude_spans=["receive", "send"])  # no per-chunk ASGI noise spans
    return app


def tracer():
    return trace.get_tracer("codeguardian")


def current_ids() -> tuple[str, str]:
    """(trace_id, span_id) of the active span as hex, or ("", "") when there is none."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return "", ""
    return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")


def _attrs(attrs: dict[str, Any]) -> dict[str, Any]:
    return {k: (v if isinstance(v, (str, bool, int, float)) else str(v)) for k, v in attrs.items() if v is not None}


@contextmanager
def span(name: str, new_trace: bool = False, kind: trace.SpanKind = trace.SpanKind.INTERNAL,
         record_errors: bool = True, **attrs: Any):
    """Start a span. new_trace=True starts a fresh trace (linked to the current one, if any).
    record_errors=False leaves error marking to the caller (e.g. LangGraph interrupts are not errors)."""
    kwargs: dict[str, Any] = {"kind": kind, "attributes": _attrs(attrs)}
    if new_trace:
        parent = trace.get_current_span().get_span_context()
        kwargs["context"] = otel_context.Context()
        if parent.is_valid:
            kwargs["links"] = [Link(parent)]
    with tracer().start_as_current_span(name, record_exception=record_errors, set_status_on_exception=record_errors,
                                        **kwargs) as s:
        yield s


def propagation_headers() -> dict[str, str]:
    """W3C trace-context headers (traceparent) for the active span; empty when tracing is off."""
    from opentelemetry.propagate import inject

    carrier: dict[str, str] = {}
    inject(carrier)
    return carrier


def mark_error(s, message: str) -> None:
    """Flag a span as failed when the error was handled (no exception escaped)."""
    s.set_status(Status(StatusCode.ERROR, message[:300]))
