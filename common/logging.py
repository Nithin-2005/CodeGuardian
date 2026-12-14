"""Structured logging with correlation ids and secret masking (section 9)."""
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
        if record.exc_info:
            payload["exc"] = mask_secrets(self.formatException(record.exc_info))
        return json.dumps(payload)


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
