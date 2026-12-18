"""Per-scan usage accounting (tokens, tool calls, LLM calls) and A2A trace hops.

Values are kept in-process keyed by the correlation id (scan_id) and copied into the
run record when a scan finishes, so the dashboard can show cost per scan. When
Application Insights is configured the same numbers are also emitted as log events."""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from typing import Any

from .logging import correlation_id, get_logger

log = get_logger("telemetry")
_lock = threading.Lock()
_usage: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
_traces: dict[str, list[dict[str, Any]]] = defaultdict(list)


def record(scan_id: str | None = None, **counters: float) -> None:
    sid = scan_id or correlation_id.get()
    with _lock:
        for k, v in counters.items():
            _usage[sid][k] += v


def usage(scan_id: str) -> dict[str, float]:
    with _lock:
        return dict(_usage.get(scan_id, {}))


def over_budget(scan_id: str, token_budget: int) -> bool:
    return usage(scan_id).get("tokens", 0) >= token_budget


def add_trace(scan_id: str, hop: dict[str, Any]) -> None:
    with _lock:
        _traces[scan_id].append(hop)
    log.info(f"trace {hop.get('protocol')} {hop.get('source')} -> {hop.get('target')} {hop.get('operation')} "
             f"{hop.get('status')} {hop.get('duration_ms')}ms")


def traces(scan_id: str) -> list[dict[str, Any]]:
    with _lock:
        return list(_traces.get(scan_id, []))


def pop(scan_id: str) -> tuple[dict[str, float], list[dict[str, Any]]]:
    with _lock:
        return dict(_usage.pop(scan_id, {})), list(_traces.pop(scan_id, []))


@contextmanager
def span(scan_id: str, protocol: str, source: str, target: str, operation: str):
    from . import tracing

    start = time.perf_counter()
    hop: dict[str, Any] = {
        "protocol": protocol,
        "source": source,
        "target": target,
        "operation": operation,
        "started_at": time.time(),
        "status": "ok",
    }
    # The same hop is also an OpenTelemetry span; its HTTP call becomes a child span.
    with tracing.span(f"{protocol} {target}.{operation}", kind=tracing.trace.SpanKind.CLIENT, scan_id=scan_id,
                      **{"rpc.system": protocol.split()[0].lower(), "rpc.service": target, "rpc.method": operation,
                         "codeguardian.source": source}) as otel_span:
        try:
            yield hop
        except Exception as exc:
            hop["status"] = "error"
            hop["error"] = str(exc)[:300]
            raise
        finally:
            hop["duration_ms"] = round((time.perf_counter() - start) * 1000, 1)
            if hop.get("status") == "error":
                tracing.mark_error(otel_span, hop.get("error", "error"))
            add_trace(scan_id, hop)
