"""PR Gate Agent: applies the gate policy and posts check-run and review results to
GitHub through github-mcp (simulated when GitHub credentials are absent)."""
from __future__ import annotations

from common import mcp_client
from common.logging import get_logger, log_metric

from .policy import decide

log = get_logger("pr-gate")
AGENT = "pr-gate-agent"


def decide_pr(payload: dict) -> dict:
    """A2A skill decide_pr: {findings, scan_ok, report_status, error?} -> GateDecision."""
    result = decide(payload.get("findings", []), payload.get("scan_ok", True), payload.get("report_status", "approved"),
                    payload.get("error")).model_dump()
    log_metric("pr_decision", "pr-gate", decision=str(getattr(result.get("decision"), "value", result.get("decision"))), blocking=len(result.get("blocking") or []),
               warnings=len(result.get("warnings") or []), findings=len(payload.get("findings", [])),
               scan_ok=bool(payload.get("scan_ok", True)), report_status=payload.get("report_status", "approved"))
    return result


def _summary(decision: dict, report_url: str, findings: list[dict], override: dict | None = None) -> str:
    counts = decision.get("counts", {})
    head = {"BLOCK": "Blocked", "APPROVE": "Approved", "APPROVE_WITH_WARNINGS": "Approved with warnings"}[decision["decision"]]
    if override:
        head = f"Approved by override ({override['user']})"
    lines = [f"## CodeGuardian AI: {head}", "", decision["reason"], "",
             "| Critical | Major | Minor | Info |", "|---|---|---|---|",
             f"| {counts.get('critical', 0)} | {counts.get('major', 0)} | {counts.get('minor', 0)} | {counts.get('info', 0)} |", ""]
    if decision.get("blocking"):
        lines += ["**Blocking findings**", *[f"- {b}" for b in decision["blocking"][:25]], ""]
    if decision.get("warnings"):
        lines += ["<details><summary>Warnings</summary>", "", *[f"- {w}" for w in decision["warnings"][:40]], "", "</details>", ""]
    if override:
        lines += [f"**Override reason:** {override['reason']} ({override['timestamp']})", ""]
    if report_url:
        lines.append(f"Full report: {report_url}")
    return "\n".join(lines)


def _annotations(findings: list[dict]) -> list[dict]:
    level = {"critical": "failure", "major": "failure", "minor": "warning", "info": "notice"}
    return [{"path": f["file_path"], "start_line": f["start_line"], "end_line": f["end_line"],
             "annotation_level": level[f["severity"]], "title": f"{f['severity'].upper()}: {f['title']}"[:255],
             "message": f"{f['explanation'][:500]}\nFix: {f['suggested_fix'][:300]}"} for f in findings[:50]]


def publish_result(payload: dict) -> dict:
    """A2A skill publish_result: {pr, decision, findings, report_url, override?} -> actions taken."""
    pr = payload["pr"]
    decision = payload["decision"]
    findings = payload.get("findings", [])
    override = payload.get("override")
    owner, repo, number = pr["owner"], pr["repo"], int(pr["number"])
    conclusion = "success" if override else decision["check_conclusion"]
    event = "APPROVE" if override else decision["review_event"]
    summary = _summary(decision, payload.get("report_url", ""), findings, override)
    actions = []
    simulate = bool(pr.get("simulated"))  # test PRs do not exist on GitHub, even when credentials are set
    check_id = pr.get("check_run_id")
    if check_id:
        actions.append(mcp_client.call("github", "update_check_run", {
            "owner": owner, "repo": repo, "check_run_id": int(check_id), "conclusion": conclusion,
            "title": summary.splitlines()[0].removeprefix("## "), "summary": summary,
            "annotations": _annotations([f for f in findings if f["severity"] in ("critical", "major", "minor")]),
            "simulate": simulate}, caller=AGENT))
    actions.append(mcp_client.call("github", "submit_review", {"owner": owner, "repo": repo, "number": number,
                                                               "event": event, "body": summary,
                                                               "commit_id": pr.get("head_sha", ""),
                                                               "simulate": simulate}, caller=AGENT))
    return {"conclusion": conclusion, "review_event": event, "actions": actions,
            "simulated": any(isinstance(a, dict) and a.get("simulated") for a in actions)}
