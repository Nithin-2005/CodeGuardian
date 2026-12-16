"""Runs LangGraph workflows in the background and finalises run records
(duration, token usage, tool calls, A2A/MCP trace, outcome)."""
from __future__ import annotations

import contextvars
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from common import telemetry
from common.config import get_settings
from common.logging import correlation_id, get_logger
from common.models import now_iso

from . import graph, progress

log = get_logger("runner")
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="scan")
TOKEN_COST_PER_1K = 0.005  # USD, blended estimate for the dashboard; adjust to your model pricing


def _display(repo: str, pr: dict | None) -> str:
    if pr and pr.get("owner"):
        return f"{pr['owner']}/{pr['repo']}"
    if repo == "demo":
        return "demo/acme-shop (seeded)"
    return repo.rstrip("/").removesuffix(".git").replace("https://github.com/", "")


def start_scan(repo: str, ref: str = "main", mode: str = "full", pr: dict | None = None,
               simulate_changes: dict | None = None, corrupt: str = "none", label: str | None = None,
               scan_id: str | None = None, wait: bool = False) -> str:
    s = get_settings()
    scan_id = scan_id or f"scan-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    display = _display(repo, pr)
    progress.create(scan_id, repo=repo, repo_display=display, ref=ref, mode=mode, pr=pr, label=label,
                    simulated=simulate_changes is not None, corrupt=corrupt)
    initial: dict[str, Any] = {"scan_id": scan_id, "repo": repo, "repo_display": display, "ref": ref, "mode": mode,
                               "pr": pr or {}, "corrupt": corrupt, "started_at": now_iso(),
                               "deadline": time.time() + s.scan_timeout_seconds}
    if simulate_changes is not None:
        initial["simulate_changes"] = simulate_changes
    ctx = contextvars.copy_context()
    future = _pool.submit(ctx.run, _execute, scan_id, lambda: graph.run(initial))
    if wait:
        future.result()
    return scan_id


def resume_scan(scan_id: str, answer: dict, wait: bool = False) -> None:
    ctx = contextvars.copy_context()
    future = _pool.submit(ctx.run, _execute, scan_id, lambda: graph.resume(scan_id, answer))
    if wait:
        future.result()


def _execute(scan_id: str, fn) -> None:
    token = correlation_id.set(scan_id)
    started = time.time()
    progress.update(scan_id, status="running", started_at=progress.get(scan_id).get("started_at") or now_iso())
    try:
        result = fn()
        interrupted = bool(result.get("__interrupt__"))
        run = progress.get(scan_id) or {}
        if run.get("status") == "failed":
            status = "failed"
        elif interrupted:
            status = "awaiting_review"
        else:
            status = "completed"
        validated = (result.get("report_draft") or {}).get("findings", [])
        fields = {"status": status, "current_step": None}
        if result.get("report_draft"):
            fields["summary"] = result["report_draft"]["executive_summary"]
            fields["report_status"] = result.get("report_status")
            fields["build_attempts"] = result.get("retry_count", 0) + 1
        fields["counts"] = {sev: sum(1 for f in validated if f["severity"] == sev) for sev in ("critical", "major", "minor", "info")}
        if result.get("decision") and not run.get("override"):
            fields["decision"] = result["decision"]["decision"]
            fields["gate"] = result["decision"]
        if result.get("publish_result"):
            fields["github"] = result["publish_result"]
        fields["candidates"] = len(result.get("candidate_findings", []))
        fields["llm_files"] = result.get("llm_files", [])
        progress.update(scan_id, **fields)
    except Exception as exc:  # noqa: BLE001
        log.exception(f"run {scan_id} crashed: {exc}")
        progress.update(scan_id, status="failed", error=str(exc)[:1000])
    finally:
        usage, traces = telemetry.pop(scan_id)
        run = progress.get(scan_id) or {}
        prev_usage = run.get("usage") or {}
        merged = {k: prev_usage.get(k, 0) + usage.get(k, 0) for k in set(prev_usage) | set(usage)}
        merged["cost_usd"] = round(merged.get("tokens", 0) / 1000 * TOKEN_COST_PER_1K, 4)
        duration = round(time.time() - started, 2) + (run.get("duration_s") or 0)
        progress.update(scan_id, usage=merged, trace=(run.get("trace") or []) + traces, duration_s=round(duration, 2),
                        finished_at=now_iso())
        try:  # Prometheus: count each scan once (a resumed PR scan adds only its extra tokens)
            from common import metrics

            first = not run.get("metrics_recorded")
            final = progress.get(scan_id) or {}
            metrics.record_scan(final.get("mode", "full") if first else None, final.get("status") if first else None,
                                duration if first else 0, final.get("decision") if first else None,
                                final.get("counts") if first else None, usage.get("tokens", 0))
            if first:
                progress.update(scan_id, metrics_recorded=True)
        except Exception as exc:  # noqa: BLE001 - metrics must never break a scan
            log.warning(f"metrics not recorded for {scan_id}: {exc}")
        progress.forget(scan_id)
        correlation_id.reset(token)
