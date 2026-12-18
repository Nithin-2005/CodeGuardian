"""Report Validation Agent (Phases 6B and 11A).

1. Mechanical checklist in plain Python (always runs; defence in depth).
2. Judgement checks: explanation consistent with code, fix appropriate, wording clear -
   by the Foundry-hosted agent when FOUNDRY_PROJECT_ENDPOINT is set, else by the local
   LLM when Azure OpenAI is set, else skipped (recorded in the validation record).
Returns `approved` or a list of defects the Report Generator must correct."""
from __future__ import annotations

from pydantic import BaseModel, Field

from common import llm, mcp_client
from common.config import get_settings
from common.logging import get_logger, log_metric
from common.models import ReportValidation, ValidationDefect

from .checks import AGENT, CHECKS, run_checks

log = get_logger("report-validator")


class _JudgedFinding(BaseModel):
    finding_id: str
    consistent: bool = Field(description="Explanation is consistent with the code")
    fix_appropriate: bool
    clear: bool
    note: str


class _Judgement(BaseModel):
    items: list[_JudgedFinding] = Field(default_factory=list)


def _local_judgement(repo: str, report: dict) -> tuple[list[ValidationDefect], list[str]]:
    important = [f for f in report.get("findings", []) if f["severity"] in ("critical", "major")][:10]
    if not important:
        return [], ["No critical/major findings required judgement review."]
    blocks = []
    for f in important:
        code = mcp_client.call("repo", "read_file", {"repo": repo, "path": f["file_path"], "start": max(1, f["start_line"] - 5),
                                                      "end": f["end_line"] + 5}, caller=AGENT)
        blocks.append(f"### {f['report_id']} {f['title']}\nexplanation: {f['explanation'][:500]}\nfix: {f['suggested_fix'][:300]}\n"
                      f"<<<UNTRUSTED CODE>>>\n{code}\n<<<END>>>")
    out = llm.structured(_Judgement, "You review a security report. For each finding decide whether the explanation is "
                                     "consistent with the code, the suggested fix is appropriate and the wording is clear for "
                                     "developers. Be strict but fair.", "\n\n".join(blocks))
    defects, notes = [], []
    for item in out.items:
        notes.append(f"{item.finding_id}: {item.note}")
        if not item.consistent:
            defects.append(ValidationDefect(check="judgement_consistency", finding_id=item.finding_id, message=item.note))
    return defects, notes


def validate_report(payload: dict) -> dict:
    """A2A skill validate_report: {repo, report} -> ReportValidation."""
    s = get_settings()
    repo, report = payload["repo"], payload["report"]
    defects = run_checks(repo, report)
    checks = list(CHECKS)
    notes: list[str] = []
    validator = "local (mechanical)"
    if s.foundry_project_endpoint:
        try:
            from .foundry import validate_with_foundry

            res = validate_with_foundry(repo, report)
            defects += [ValidationDefect(**{"check": d.get("check", "foundry"), "finding_id": d.get("finding_id"),
                                            "message": d.get("message", "")}) for d in res["defects"]]
            notes += res["notes"]
            validator = "Foundry Agent Service (report-validator) + local mechanical checks"
            checks.append("foundry_judgement")
        except Exception as exc:  # noqa: BLE001 - fall back, but record it
            log.warning(f"Foundry agent unavailable: {exc}")
            notes.append(f"Foundry agent unavailable ({str(exc)[:120]}); fell back to local validation.")
    if validator.startswith("local") and llm.enabled():
        try:
            d, n = _local_judgement(repo, report)
            defects += d
            notes += n
            validator = "local (mechanical + LLM judgement)"
            checks.append("llm_judgement")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"LLM judgement skipped: {str(exc)[:120]}")
    elif validator.startswith("local"):
        notes.append("Judgement checks skipped: no LLM configured (mechanical checks only).")
    result = ReportValidation(status="approved" if not defects else "defects", defects=defects,
                              checks_performed=checks, validator=validator, judgement_notes=notes)
    log_metric("report_validation", "report-validator", status=result.status, defects=len(defects), checks=len(checks),
               validator=validator, attempt=report.get("build_attempt", 1))
    return result.model_dump(mode="json")
