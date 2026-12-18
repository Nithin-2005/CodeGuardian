"""Orchestrator workflow with LangGraph (Phase 8 / section 4.8).

prepare_repo -> scan (fan-out per file group, reducer on candidate_findings)
  -> validate_findings -> build_report -> validate_report
  -> [approved] publish (full) | decide_pr -> publish (PR)
  -> [defects and retry_count < limit] build_report
  -> [otherwise] fail (fail closed)
publish -> [PR blocked by policy] human_review (interrupt) -> [override] apply_override

Every agent is reached through A2A; every tool through MCP. A global time budget and
any node error route to `fail`. Compiled with a SQLite checkpointer (thread per scan),
so runs survive restarts and can pause for human approval and resume."""
from __future__ import annotations

import operator
import sqlite3
import time
import traceback
from functools import lru_cache, wraps
from pathlib import PurePosixPath
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from common import a2a, mcp_client, memory, reports, telemetry, tracing
from common.config import get_settings
from common.logging import correlation_id, get_logger
from common.models import Override

from . import progress

log = get_logger("graph")


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    repo_display: str
    ref: str
    mode: str  # full | pr
    workspace: str
    commit: str
    deadline: float
    started_at: str
    file_inventory: list
    files_skipped: list
    groups: list
    changed_files: list
    pr: dict
    simulate_changes: dict
    corrupt: str  # none | once | always (fault injection for tests/demo)
    candidate_findings: Annotated[list, operator.add]
    tool_status: Annotated[list, operator.add]
    injection_markers: Annotated[list, operator.add]
    llm_files: Annotated[list, operator.add]
    scan_errors: Annotated[list, operator.add]
    validated_findings: list
    rejected: list
    suppressed: list
    advisory: list
    fixed: list
    validation_stats: dict
    report_draft: dict
    report_status: str
    report_defects: list
    removed: list
    retry_count: int
    decision: dict
    report_urls: dict
    publish_result: dict
    override: dict
    errors: list
    failed: bool


class _Fail(Exception):
    pass


def node(name: str):
    """Wrap a node: correlation id, progress tracking, time budget, error -> fail routing."""
    def deco(fn):
        @wraps(fn)
        def wrapper(state: dict) -> dict:
            sid = state.get("scan_id", "-")
            token = correlation_id.set(sid)
            progress.step_start(sid, name, state.get("detail"))
            # one span per node, child of the scan's root span (interrupts are not errors)
            with tracing.span(f"node {name}", record_errors=False, scan_id=sid,
                              **{"langgraph.node": name, "codeguardian.detail": state.get("detail")}) as otel_span:
                try:
                    if name not in ("fail", "publish", "apply_override", "human_review") and state.get("deadline") \
                            and time.time() > state["deadline"]:
                        raise _Fail(f"global time budget of {get_settings().scan_timeout_seconds}s exceeded before {name}")
                    out = fn(state) or {}
                    progress.step_end(sid, name, "ok", out.pop("_detail", None))
                    return out
                except Exception as exc:
                    if type(exc).__name__ in ("GraphInterrupt", "Interrupt") or "Interrupt" in type(exc).__name__:
                        progress.step_end(sid, name, "waiting", "awaiting human decision")
                        raise
                    otel_span.record_exception(exc)
                    tracing.mark_error(otel_span, f"{name}: {exc}")
                    log.error(f"node {name} failed: {exc}\n{traceback.format_exc(limit=3)}")
                    progress.step_end(sid, name, "error", str(exc)[:300])
                    if name == "scan":  # parallel branch: only reducer keys may be written
                        return {"scan_errors": [f"{name}: {exc}"]}
                    return {"failed": True, "errors": (state.get("errors") or []) + [f"{name}: {exc}"]}
                finally:
                    correlation_id.reset(token)
        return wrapper
    return deco


# ------------------------------------------------------------------ nodes
@node("prepare_repo")
def prepare_repo(state: ScanState) -> dict:
    s = get_settings()
    pr = dict(state.get("pr") or {})
    if state["mode"] == "pr" and pr and not pr.get("check_run_id"):
        try:  # webhook-triggered runs already have one; simulated / API-triggered runs create it here
            check = mcp_client.call("github", "create_check_run", {"owner": pr["owner"], "repo": pr["repo"],
                                                                   "head_sha": pr.get("head_sha", ""),
                                                                   "simulate": bool(pr.get("simulated"))},
                                    caller="orchestrator")
            pr["check_run_id"] = check.get("id")
            progress.update(state["scan_id"], pr=pr)
        except Exception as exc:  # noqa: BLE001
            log.warning(f"could not create check run: {exc}")
    if state["mode"] == "pr" and state.get("simulate_changes") is not None:
        base = mcp_client.call("repo", "clone_repo", {"source": state["repo"], "ref": state.get("ref", "main")}, caller="orchestrator")
        changes = state["simulate_changes"]
        ws = mcp_client.call("repo", "create_pr_workspace", {"base_repo": base["repo"], "changed_files": changes.get("files", {}),
                                                             "deleted_files": changes.get("deleted", [])}, caller="orchestrator")
        workspace, commit = ws["repo"], base["commit"] + "+pr"
        changed = sorted(changes.get("files", {}))
    else:
        cloned = mcp_client.call("repo", "clone_repo", {"source": state["repo"], "ref": pr.get("head_sha") or state.get("ref", "main")},
                                 caller="orchestrator")
        workspace, commit = cloned["repo"], cloned["commit"]
        changed = []
        if state["mode"] == "pr":
            files = mcp_client.call("github", "get_pr_files", {"owner": pr["owner"], "repo": pr["repo"], "number": int(pr["number"])},
                                    caller="orchestrator")
            changed = sorted(f["filename"] for f in files if f["status"] != "removed")
    inv = mcp_client.call("repo", "inventory", {"repo": workspace}, caller="orchestrator")
    inventory = inv["files"][: s.max_files]
    skipped = inv["skipped"] + [{"path": f["path"], "reason": "MAX_FILES limit"} for f in inv["files"][s.max_files:]]
    paths = {f["path"] for f in inventory}

    if state["mode"] == "pr":
        targets = set(p for p in changed if p in paths)
        # neighbouring files: modules importing a changed module (shared functions)
        for p in list(targets):
            if p.endswith(".py"):
                mod = str(PurePosixPath(p).with_suffix("")).replace("/", ".")
                stem = PurePosixPath(p).stem
                hits = mcp_client.call("repo", "search_code", {"repo": workspace, "query": rf"(from {mod} import|import {mod}\b|from \S+ import .*\b{stem}\b)",
                                                               "glob": "**/*.py", "max_results": 20}, caller="orchestrator")
                targets |= {h["path"] for h in hits if h["path"] in paths}
        groups = [sorted(targets)] if targets else []
    else:
        by_dir: dict[str, list[str]] = {}
        for f in inventory:
            parts = f["path"].split("/")
            key = "/".join(parts[:2]) if len(parts) > 2 else parts[0] if len(parts) > 1 else "(root)"
            by_dir.setdefault(key, []).append(f["path"])
        groups = list(by_dir.values())
        while len(groups) > 8:  # cap fan-out width
            groups.sort(key=len)
            groups = [groups[0] + groups[1]] + groups[2:]
    progress.update(state["scan_id"], workspace=workspace, commit=commit, files=len(inventory), groups=len(groups),
                    changed_files=changed)
    return {"pr": pr, "workspace": workspace, "commit": commit, "file_inventory": inventory, "files_skipped": skipped,
            "groups": groups, "changed_files": changed, "retry_count": 0, "errors": [], "failed": False,
            "_detail": f"{len(inventory)} files, {len(groups)} group(s)" + (f", {len(changed)} changed" if changed else "")}


def fan_out(state: ScanState):
    if state.get("failed"):
        return "fail"
    if not state.get("groups"):
        return "validate_findings"  # nothing to scan (e.g. docs-only PR)
    inv = {f["path"]: f for f in state["file_inventory"]}
    return [Send("scan_group", {"scan_id": state["scan_id"], "workspace": state["workspace"], "files": g,
                                "inventory": [inv[p] for p in g if p in inv], "deadline": state["deadline"],
                                "detail": f"group {i + 1}/{len(state['groups'])}: {len(g)} files"})
            for i, g in enumerate(state["groups"])]


@node("scan")
def scan_group(state: dict) -> dict:
    try:
        res = a2a.send("scanner-agent", "scan_files", {"repo": state["workspace"], "files": state["files"],
                                                       "inventory": state["inventory"], "deadline": state["deadline"]},
                       scan_id=state["scan_id"])
    except Exception as exc:  # noqa: BLE001 - recorded; validate_findings fails closed
        return {"scan_errors": [str(exc)[:300]], "_detail": "scanner failed"}
    return {"candidate_findings": res["findings"], "tool_status": res["tool_status"],
            "injection_markers": res.get("injection_markers", []), "llm_files": res.get("llm_files", []),
            "_detail": f"{len(res['findings'])} candidates from {res['files_scanned']} files"}


@node("validate_findings")
def validate_findings(state: ScanState) -> dict:
    if state.get("scan_errors"):
        raise _Fail("scan failed: " + "; ".join(state["scan_errors"])[:400])
    res = a2a.send("validator-agent", "validate_findings", {"repo": state["workspace"], "repo_key": state["repo_display"],
                                                            "findings": state.get("candidate_findings", [])},
                   scan_id=state["scan_id"])
    validated, fixed = memory.tag_and_diff(state["repo_display"], res["validated"])
    if state["mode"] == "pr":
        fixed = []
    stats = res["stats"]
    progress.update(state["scan_id"], validation_stats=stats)
    return {"validated_findings": validated, "rejected": res["rejected"], "suppressed": res["suppressed"], "fixed": fixed,
            "advisory": res.get("advisory", []),
            "validation_stats": stats,
            "_detail": f"{stats['validated']} confirmed, {stats['rejected']} rejected, {stats['suppressed']} suppressed"
                       + (f", {stats.get('advisory', 0)} AI notes" if stats.get("advisory") else "")}


@node("build_report")
def build_report(state: ScanState) -> dict:
    retry = state.get("retry_count", 0)
    rebuilding = bool(state.get("report_defects"))
    if rebuilding:
        retry += 1
    corrupt = state.get("corrupt", "none")
    meta = {"scan_id": state["scan_id"], "repo": state["repo"], "repo_display": state["repo_display"], "ref": state.get("ref"),
            "commit": state.get("commit"), "mode": state["mode"], "started_at": state.get("started_at"),
            "files_scanned": len(state.get("file_inventory", [])) if state["mode"] == "full" else len({p for g in state.get("groups", []) for p in g}),
            "files_skipped": state.get("files_skipped", []), "changed_files": state.get("changed_files") or None}
    stats = state.get("validation_stats") or {}
    draft = a2a.send("report-agent", "build_report", {
        "meta": meta, "validated": state.get("validated_findings", []), "suppressed": state.get("suppressed", []),
        "fixed": state.get("fixed", []), "advisory": state.get("advisory", []),
        "tool_status": _dedupe_status(state.get("tool_status", [])),
        "candidate_count": stats.get("candidates", 0), "rejected_count": stats.get("rejected", 0),
        "injection_markers": state.get("injection_markers", []), "defects": state.get("report_defects") or [],
        "removed": state.get("removed") or [], "attempt": retry + 1,
        "corrupt": corrupt == "always" or (corrupt == "once" and retry == 0),
    }, scan_id=state["scan_id"])
    removed = draft.pop("_removed", [])
    return {"report_draft": draft, "retry_count": retry, "removed": removed,
            "_detail": f"attempt {retry + 1}: {len(draft['findings'])} findings"}


def _dedupe_status(statuses: list[dict]) -> list[dict]:
    out: dict[str, dict] = {}
    for st in statuses:
        prev = out.get(st.get("tool"))
        if not prev or (prev.get("status") != "ok" and st.get("status") == "ok"):
            out[st.get("tool")] = st
        elif prev and "count" in prev and "count" in st:
            prev["count"] = prev.get("count", 0) + st.get("count", 0)
    return list(out.values())


@node("validate_report")
def validate_report(state: ScanState) -> dict:
    res = a2a.send("report-validator-agent", "validate_report", {"repo": state["workspace"], "report": state["report_draft"]},
                   scan_id=state["scan_id"])
    draft = {**state["report_draft"], "validation": res}
    return {"report_draft": draft, "report_status": res["status"], "report_defects": res["defects"],
            "_detail": f"{res['status']} ({len(res['defects'])} defects) by {res['validator']}"}


def route_after_report_check(s: ScanState) -> str:
    if s.get("failed"):
        return "fail"
    if s["report_status"] == "approved":
        return "decide_pr" if s["mode"] == "pr" else "publish"
    return "build_report" if s.get("retry_count", 0) < get_settings().report_retry_limit else "fail"


@node("decide_pr")
def decide_pr(state: ScanState) -> dict:
    decision = a2a.send("pr-gate-agent", "decide_pr", {"findings": state["report_draft"]["findings"], "scan_ok": True,
                                                       "report_status": state["report_status"]}, scan_id=state["scan_id"])
    draft = state["report_draft"]
    draft["executive_summary"]["gate_result"] = decision["decision"]
    return {"decision": decision, "report_draft": draft, "_detail": decision["decision"]}


def _save_report(scan_id: str, report: dict) -> dict:
    from services.report_agent.render import render_html, render_json, render_pdf

    urls = {"json": reports.save(scan_id, "report.json", render_json(report).encode(), "application/json"),
            "html": reports.save(scan_id, "report.html", render_html(report).encode(), "text/html")}
    try:
        urls["pdf"] = reports.save(scan_id, "report.pdf", render_pdf(report), "application/pdf")
    except Exception as exc:  # noqa: BLE001
        log.warning(f"PDF rendering failed: {exc}")
    return urls


@node("publish")
def publish(state: ScanState) -> dict:
    report = state["report_draft"]
    urls = _save_report(state["scan_id"], report)
    memory.save_scan_findings(state["repo_display"], state["scan_id"], report["findings"], state.get("fixed", []),
                              full_scan=state["mode"] == "full")
    result = None
    if state["mode"] == "pr" and state.get("pr"):
        result = a2a.send("pr-gate-agent", "publish_result", {
            "pr": state["pr"], "decision": state["decision"], "findings": report["findings"],
            "report_url": get_settings().public_base_url.rstrip("/") + urls.get("html", "")}, scan_id=state["scan_id"])
    progress.update(state["scan_id"], report_urls=urls, decision=(state.get("decision") or {}).get("decision"),
                    summary=report["executive_summary"])
    return {"report_urls": urls, "publish_result": result,
            "_detail": "report stored" + (f"; GitHub {result['conclusion']}" if result else "")}


def route_after_publish(s: ScanState) -> str:
    if s.get("failed"):
        return "fail"
    d = s.get("decision") or {}
    if s["mode"] == "pr" and d.get("decision") == "BLOCK" and not d.get("fail_closed"):
        return "human_review"
    return END


@node("human_review")
def human_review(state: ScanState) -> dict:
    # The runner marks the run "awaiting_review" when the graph pauses here. Setting it in this node would
    # flip a resumed run back to "awaiting_review", because LangGraph re-executes the node on resume.
    answer = interrupt({"scan_id": state["scan_id"], "question": "PR blocked. Approve override?",
                        "blocking": state["decision"].get("blocking", [])})
    answer = answer if isinstance(answer, dict) else {"approve": False}
    if not answer.get("approve") and answer.get("user"):
        # Record "Keep blocked" in the same audit trail as approvals, so every human decision is traceable.
        from common.store import get_store

        review = Override(scan_id=state["scan_id"], user=answer["user"],
                          reason=answer.get("reason") or "Kept blocked by reviewer", approved=False)
        get_store().upsert("overrides", {"id": state["scan_id"], "pk": state["repo_display"], **review.model_dump(),
                                         "pr": state.get("pr"), "blocking": state["decision"].get("blocking", [])})
        progress.update(state["scan_id"], review=review.model_dump())
        _count_review("kept_blocked")
    return {"override": answer}


def _count_review(outcome: str) -> None:
    try:
        from common import metrics

        metrics.HUMAN_REVIEWS.labels(outcome).inc()
    except Exception:  # noqa: BLE001 - metrics must never break the workflow
        pass


def route_after_review(s: ScanState) -> str:
    return "apply_override" if (s.get("override") or {}).get("approve") else END


@node("apply_override")
def apply_override(state: ScanState) -> dict:
    from common.store import get_store

    ov = Override(scan_id=state["scan_id"], user=state["override"]["user"], reason=state["override"]["reason"])
    get_store().upsert("overrides", {"id": state["scan_id"], "pk": state["repo_display"], **ov.model_dump(),
                                     "pr": state.get("pr"), "blocking": state["decision"].get("blocking", [])})
    result = a2a.send("pr-gate-agent", "publish_result", {
        "pr": state["pr"], "decision": state["decision"], "findings": state["report_draft"]["findings"],
        "report_url": get_settings().public_base_url.rstrip("/") + (state.get("report_urls") or {}).get("html", ""),
        "override": ov.model_dump()}, scan_id=state["scan_id"])
    progress.update(state["scan_id"], override=ov.model_dump(), decision="APPROVE (override)")
    _count_review("approved")
    return {"publish_result": result, "_detail": f"override by {ov.user}"}


@node("fail")
def fail(state: ScanState) -> dict:
    reason = "; ".join(state.get("errors") or []) or (
        f"report validation failed after {state.get('retry_count', 0)} rebuild(s): "
        + "; ".join(d["message"] for d in (state.get("report_defects") or [])[:3]))
    decision = None
    if state["mode"] == "pr" and state.get("pr"):
        try:
            decision = a2a.send("pr-gate-agent", "decide_pr", {"findings": [], "scan_ok": False, "report_status": "failed",
                                                               "error": reason[:300]}, scan_id=state["scan_id"])
            a2a.send("pr-gate-agent", "publish_result", {"pr": state["pr"], "decision": decision, "findings": [],
                                                         "report_url": ""}, scan_id=state["scan_id"])
        except Exception as exc:  # noqa: BLE001
            log.error(f"could not publish fail-closed result: {exc}")
    progress.update(state["scan_id"], status="failed", error=reason[:1000],
                    decision=(decision or {}).get("decision") or ("BLOCK" if state["mode"] == "pr" else None))
    return {"decision": decision, "_detail": reason[:200]}


def _ok_or_fail(nxt: str):
    return lambda s: "fail" if s.get("failed") else nxt


# ------------------------------------------------------------------ graph
def build_graph(checkpointer=None):
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan_group", scan_group), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report), ("decide_pr", decide_pr),
                     ("publish", publish), ("human_review", human_review), ("apply_override", apply_override),
                     ("fail", fail)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan_group", "validate_findings", "fail"])
    g.add_edge("scan_group", "validate_findings")
    g.add_conditional_edges("validate_findings", _ok_or_fail("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", _ok_or_fail("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges("validate_report", route_after_report_check,
                            {"decide_pr": "decide_pr", "publish": "publish", "build_report": "build_report", "fail": "fail"})
    g.add_conditional_edges("decide_pr", _ok_or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, ["human_review", "fail", END])
    g.add_conditional_edges("human_review", route_after_review, ["apply_override", END])
    g.add_edge("apply_override", END)
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)


@lru_cache(maxsize=1)
def get_app():
    from langgraph.checkpoint.sqlite import SqliteSaver

    conn = sqlite3.connect(str(get_settings().data_dir / "checkpoints.db"), check_same_thread=False)
    return build_graph(SqliteSaver(conn))


def run(initial: dict) -> dict:
    cfg = {"configurable": {"thread_id": initial["scan_id"]}, "recursion_limit": 60}
    return get_app().invoke(initial, cfg)


def resume(scan_id: str, answer: dict) -> dict:
    cfg = {"configurable": {"thread_id": scan_id}, "recursion_limit": 60}
    return get_app().invoke(Command(resume=answer), cfg)


def graph_mermaid() -> str:
    try:
        return build_graph().get_graph().draw_mermaid()
    except Exception:  # noqa: BLE001
        return ""


def state_snapshot(scan_id: str) -> dict[str, Any]:
    snap = get_app().get_state({"configurable": {"thread_id": scan_id}})
    return {"next": list(snap.next), "values_keys": list((snap.values or {}).keys())}


__all__ = ["build_graph", "run", "resume", "get_app", "telemetry"]
