"""PR gate decision policy (section 4.4). Deterministic and auditable: code, not the
LLM, makes the final decision. The LLM only supplies findings upstream."""
from __future__ import annotations

from collections import Counter

from common.models import GateDecision

BLOCKING_SEVERITIES = {"critical", "major"}
BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}


def decide(findings: list[dict], scan_ok: bool = True, report_status: str = "approved", error: str | None = None) -> GateDecision:
    counts = dict(Counter(f["severity"] for f in findings))
    if not scan_ok or report_status != "approved":
        reason = error or ("report validation failed" if report_status != "approved" else "scan failed or timed out")
        return GateDecision(decision="BLOCK", reason=f"Fail closed: {reason}. A human re-run is required.",
                            counts=counts, check_conclusion="failure", review_event="REQUEST_CHANGES", fail_closed=True)
    blocking = [f for f in findings if f["severity"] in BLOCKING_SEVERITIES and f["category"] in BLOCKING_CATEGORIES]
    warnings = [f for f in findings if f not in blocking]
    label = lambda f: f"{f.get('report_id') or f.get('id')} {f['severity']} {f['title']} ({f['file_path']}:{f['start_line']})"  # noqa: E731
    if blocking:
        return GateDecision(decision="BLOCK",
                            reason=f"{len(blocking)} blocking finding(s): critical/major vulnerability, bug or error.",
                            blocking=[label(f) for f in blocking], warnings=[label(f) for f in warnings], counts=counts,
                            check_conclusion="failure", review_event="REQUEST_CHANGES")
    if warnings:
        return GateDecision(decision="APPROVE_WITH_WARNINGS",
                            reason=f"Only minor findings or code smells ({len(warnings)}); not blocking.",
                            warnings=[label(f) for f in warnings], counts=counts, check_conclusion="success",
                            review_event="APPROVE")
    return GateDecision(decision="APPROVE", reason="No findings.", counts=counts, check_conclusion="success",
                        review_event="APPROVE")
