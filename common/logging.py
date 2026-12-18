"""Structured logging with correlation ids and secret masking (section 9).

One JSON object per line on stdout: ts, level, logger, service, scan_id, trace_id, span_id, msg.
In docker compose Filebeat ships these lines through Logstash into Elasticsearch (Kibana)."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from datetime import datetime, timezone

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|pwd)(\s*[=:]\s*)(['\"]?)([^\s'\"]{4,})"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(sk-[A-Za-z0-9]{20,})\b"),
]


def mask_secrets(text: str) -> str:
    """Mask secret-looking values so they never reach logs or reports."""
    if not text:
        return text

    def _kv(m: re.Match) -> str:
        val = m.group(4)
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{val[:2]}{'*' * min(8, max(4, len(val) - 2))}"

    text = _SECRET_PATTERNS[0].sub(_kv, text)
    for pat in _SECRET_PATTERNS[1:]:
        text = pat.sub(lambda m: m.group(1)[:4] + "*" * 8, text)
    return text


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "scan_id": correlation_id.get(),
            "msg": mask_secrets(record.getMessage()),
        }
        from . import tracing  # late import: tracing must not be imported before logging is configured

        if tracing.SERVICE:
            payload["service"] = tracing.SERVICE
        trace_id, span_id = tracing.current_ids()
        if trace_id:  # lets Kibana jump from a log line to its trace in Jaeger
            payload["trace_id"], payload["span_id"] = trace_id, span_id
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):  # structured extras, e.g. the access log's http_* fields
            payload.update(fields)
        if record.exc_info:
            payload["exc"] = mask_secrets(self.formatException(record.exc_info))
        return json.dumps(payload)


class AccessLogMiddleware:
    """One JSON access line per HTTP request, written while the request's trace span is active,
    so it carries trace_id/span_id (uvicorn's own access log runs after the request and cannot).
    Health checks and Prometheus scrapes are not logged."""

    SKIP = ("/health", "/metrics", "/.well-known/")

    def __init__(self, app):
        self.app = app
        self.log = get_logger("access")

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or path.startswith(self.SKIP):
            return await self.app(scope, receive, send)
        import time

        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        start = time.perf_counter()
        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            ms = round((time.perf_counter() - start) * 1000, 1)
            method = scope.get("method", "GET")
            level = logging.ERROR if status["code"] >= 500 else logging.WARNING if status["code"] >= 400 else logging.INFO
            self.log.log(level, f"{method} {path} {status['code']} {ms}ms", extra={"fields": {
                "http_method": method, "url_path": path, "http_status": status["code"], "duration_ms": ms}})


def log_metric(name: str, component: str, **fields) -> None:
    """A structured METRIC event for one step of a scan, e.g. METRIC validation {"candidates": 39, ...}.
    Every field becomes its own searchable Elasticsearch field; scan_id and trace_id are added as usual,
    so filtering Kibana by scan_id shows the scan step by step."""
    clean = {k: (round(v, 2) if isinstance(v, float) else v) for k, v in fields.items() if v is not None}
    get_logger(component).info(f"METRIC {name} {json.dumps(clean, default=str)}",
                               extra={"fields": {"metric": name, "component": component, **clean}})


_configured = False


def get_logger(name: str) -> logging.Logger:
    global _configured
    if not _configured:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(_JsonFormatter())
        root = logging.getLogger("codeguardian")
        root.setLevel(logging.INFO)
        root.addHandler(handler)
        root.propagate = False
        _configured = True
        _setup_azure_monitor()
    return logging.getLogger(f"codeguardian.{name}")


def _setup_azure_monitor() -> None:
    """Enable Application Insights (OpenTelemetry) when a connection string is configured."""
    import os

    if not os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
        return
    try:  # optional dependency: azure-monitor-opentelemetry
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(logger_name="codeguardian")
    except Exception:  # pragma: no cover - telemetry must never break the app
        logging.getLogger("codeguardian").warning("Azure Monitor OpenTelemetry not available")
