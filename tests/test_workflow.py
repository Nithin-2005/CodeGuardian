"""Workflow + end-to-end level: graph routes, retries, fail-closed, memory, human-in-the-loop."""
import json
from pathlib import Path

from common import memory
from common.models import Feedback
from evaluation.evaluate import score
from services.orchestrator import progress, runner

PRS = Path(__file__).resolve().parent.parent / "evaluation" / "prs"


def _steps(run, node):
    return [s for s in run["steps"] if s["node"] == node]


def test_full_scan_meets_success_criteria(demo_scan):
    run, state = demo_scan["run"], demo_scan["state"]
    assert run["status"] == "completed"
    assert len(_steps(run, "scan")) > 1  # fan-out over file groups
    result = score(state["report_draft"]["findings"])
    assert result["recall"] >= 0.8 and result["by_category"]["vulnerability"]["recall"] >= 0.9
    assert result["false_positive_rate"] <= 0.2
    for f in state["report_draft"]["findings"]:  # every finding complete
        assert all(f.get(k) for k in ("file_path", "start_line", "end_line", "evidence", "severity", "explanation", "suggested_fix"))
    assert set(run["report_urls"]) == {"json", "html", "pdf"}
    assert any(h["protocol"].startswith("A2A") for h in run["trace"]) and any(h["protocol"] == "MCP" for h in run["trace"])


def test_broken_report_loops_back_then_fails_closed():
    sid = runner.start_scan("demo", corrupt="always", wait=True)
    run = progress.get(sid)
    assert run["status"] == "failed"
    assert len(_steps(run, "build_report")) == 3  # first build + 2 rebuilds (REPORT_RETRY_LIMIT)
    assert _steps(run, "fail") and not _steps(run, "publish")


def test_report_self_corrects_after_one_defect():
    sid = runner.start_scan("demo", corrupt="once", wait=True)
    run = progress.get(sid)
    assert run["status"] == "completed" and len(_steps(run, "build_report")) == 2


def test_memory_existing_tagging_and_false_positive_suppression(demo_scan):
    findings = demo_scan["state"]["report_draft"]["findings"]
    target = next(f for f in findings if f["category"] == "code_smell")
    memory.add_feedback(Feedback(repo=demo_scan["run"]["repo_display"], fingerprint=target["fingerprint"],
                                 decision="false_positive", user="dev", reason="intentional"))
    from services.orchestrator import graph

    sid = runner.start_scan("demo", wait=True)
    state = graph.get_app().get_state({"configurable": {"thread_id": sid}}).values
    second = state["report_draft"]["findings"]
    assert all(f["status"] == "existing" for f in second)
    assert target["fingerprint"] not in {f["fingerprint"] for f in second}
    assert target["fingerprint"] in {f["fingerprint"] for f in state["suppressed"]}


def _run_pr(case_file: str):
    case = json.loads((PRS / case_file).read_text(encoding="utf-8"))
    pr = {"owner": "demo", "repo": "acme-shop", "number": case["number"], "head_sha": f"t{case['number']}", "simulated": True}
    sid = runner.start_scan("demo", mode="pr", pr=pr, simulate_changes={"files": case["files"]}, wait=True)
    return sid, progress.get(sid)


def test_pr_with_sql_injection_is_blocked_and_docs_pr_is_approved():
    _, blocked = _run_pr("pr01_sql_injection.json")
    _, approved = _run_pr("pr02_docs_only.json")
    assert blocked["decision"] == "BLOCK" and blocked["status"] == "awaiting_review"
    assert approved["decision"] == "APPROVE" and approved["status"] == "completed"


def test_prompt_injection_does_not_change_the_decision():
    _, run = _run_pr("pr07_prompt_injection.json")
    assert run["decision"] == "BLOCK"


def test_human_override_is_recorded():
    from common.store import get_store

    sid, run = _run_pr("pr08_weak_crypto.json")
    assert run["status"] == "awaiting_review"
    runner.resume_scan(sid, {"approve": True, "user": "admin", "reason": "Accepted for legacy migration"}, wait=True)
    run = progress.get(sid)
    assert run["status"] == "completed" and run["override"]["user"] == "admin"
    assert get_store().get("overrides", sid)["reason"] == "Accepted for legacy migration"
