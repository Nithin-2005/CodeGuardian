"""Report Generator Agent (section 7).

Groups, de-duplicates and explains validated findings, then builds the report draft
(JSON structure) with all sections required by the specification:
1 executive summary, 2 scope and method, 3 findings overview, 4 detailed findings,
5 suppressed findings, 6 dependency and secret scan, 7 code quality, 8 recommendations,
9 validation record (filled after the Report Validation Agent), appendix.

When the Report Validation Agent returns defects the orchestrator calls build_report
again with those defects and this agent corrects them (drops unverifiable findings,
repairs malformed references, recomputes the summary)."""
from __future__ import annotations

import os
import re
from collections import Counter, defaultdict

from common import llm
from common.config import get_settings
from common.logging import get_logger, log_metric, mask_secrets
from common.models import CWE_RE, OWASP_RE, SEVERITY_ORDER, Severity, now_iso

log = get_logger("report")
AGENT = "report-agent"
SEVERITIES = ["critical", "major", "minor", "info"]
CATEGORIES = ["vulnerability", "bug", "error", "code_smell"]
SECRET_RULES = {"SECRET", "B105", "B106", "B107"}
KNOWLEDGE_SOURCES = ["OWASP Top 10:2021", "MITRE CWE (selected entries)", "Python Secure Coding Guide",
                     "JavaScript / Node.js Secure Coding Guide", "Acme Engineering Coding Standards v3",
                     "CodeGuardian remediation patterns"]


def _risk(counts: dict[str, int]) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("major"):
        return "High"
    if counts.get("minor"):
        return "Medium"
    return "Low"


def _fix_example(f: dict) -> str:
    from rag.retrieve import retrieve

    if not f.get("cwe"):
        return ""
    hits = [h for h in retrieve(f"Fix pattern {f['title']}", k=6, cwe_id=f["cwe"]) if h.get("topic") == "remediation"
            and h.get("cwe_id") == f["cwe"]]
    return hits[0]["content"].split("\n", 1)[-1].strip() if hits else ""


def _apply_defects(findings: list[dict], defects: list[dict]) -> tuple[list[dict], list[dict]]:
    """Correct the draft according to Report Validation defects."""
    removed = []
    by_id = defaultdict(list)
    for d in defects:
        if d.get("finding_id"):
            by_id[d["finding_id"]].append(d)
    kept = []
    for f in findings:
        issues = by_id.get(f.get("report_id") or f.get("id"), [])
        drop = False
        for d in issues:
            check = d["check"]
            if check in ("path_exists", "line_range", "evidence_present", "duplicate"):
                drop = True
            elif check == "cwe_format":
                f["cwe"] = f["cwe"] if f.get("cwe") and CWE_RE.match(f["cwe"]) else None
            elif check == "owasp_format":
                f["owasp"] = f["owasp"] if f.get("owasp") and OWASP_RE.match(f["owasp"]) else None
            elif check == "required_fields":
                f["suggested_fix"] = f.get("suggested_fix") or "Review and remediate according to the referenced guidance."
                f["explanation"] = f.get("explanation") or f["title"]
        if drop:
            removed.append({**f, "removed_reason": "; ".join(d["message"] for d in issues)})
        else:
            kept.append(f)
    return kept, removed


def build_report(payload: dict) -> dict:
    """A2A skill build_report: {meta, validated, suppressed, fixed, rejected_count, tool_status, defects?}."""
    s = get_settings()
    meta = payload.get("meta", {})
    findings = [dict(f) for f in payload.get("validated", [])]
    defects = payload.get("defects") or []
    removed: list[dict] = list(payload.get("removed") or [])
    if defects:
        findings, newly_removed = _apply_defects(findings, defects)
        removed += newly_removed

    # stable ordering and report ids (CG-0001...)
    findings.sort(key=lambda f: (SEVERITY_ORDER[Severity(f["severity"])], CATEGORIES.index(f["category"]),
                                 f["file_path"], f["start_line"]))
    for i, f in enumerate(findings, 1):
        f["report_id"] = f"CG-{i:04d}"
        if f.get("rule_id") in SECRET_RULES or f.get("cwe") == "CWE-798":
            f["evidence"] = mask_secrets(f.get("evidence", ""))
            f["masked"] = True
        if f["category"] in ("vulnerability", "bug") and not f.get("fix_example"):
            f["fix_example"] = _fix_example(f)

    # Fault injection (tests / demo of the retry-then-fail-closed path)
    if payload.get("corrupt") and os.environ.get("ALLOW_FAULT_INJECTION", "true").lower() == "true":
        findings.append({**(findings[0] if findings else {}), "report_id": f"CG-{len(findings) + 1:04d}",
                         "id": "corrupt-1", "file_path": "app/does_not_exist.py", "start_line": 9999, "end_line": 9999,
                         "title": "Injected corrupt finding", "category": "vulnerability", "severity": "critical",
                         "evidence": "fake()", "explanation": "x", "suggested_fix": "x", "cwe": "CWE-XYZ"})

    sev_counts = Counter(f["severity"] for f in findings)
    cat_counts = Counter(f["category"] for f in findings)
    matrix = {sev: {cat: sum(1 for f in findings if f["severity"] == sev and f["category"] == cat) for cat in CATEGORIES}
              for sev in SEVERITIES}
    file_scores: dict[str, int] = Counter()
    weight = {"critical": 10, "major": 5, "minor": 2, "info": 1}
    for f in findings:
        file_scores[f["file_path"]] += weight[f["severity"]]
    top_files = [{"file": p, "score": sc, "findings": sum(1 for f in findings if f["file_path"] == p)}
                 for p, sc in file_scores.most_common(5)]
    status_counts = Counter(f.get("status", "new") for f in findings)
    dependencies = [f for f in findings if f.get("rule_id") == "DEP-VULN" or f.get("cwe") == "CWE-1395"]
    secrets = [f for f in findings if f.get("masked")]
    smells = [f for f in findings if f["category"] == "code_smell"]
    smell_rules = Counter(f["title"] for f in smells)
    smell_files = Counter(f["file_path"] for f in smells)
    blocking = [f for f in findings if f["severity"] in ("critical", "major") and f["category"] != "code_smell"]

    summary_text = _summary_text(meta, sev_counts, cat_counts, blocking)
    report = {
        "schema": "codeguardian.report/v1",
        "scan_id": meta.get("scan_id"),
        "generated_at": now_iso(),
        "executive_summary": {
            "repository": meta.get("repo_display", meta.get("repo")),
            "branch": meta.get("ref"),
            "commit": meta.get("commit"),
            "mode": meta.get("mode", "full"),
            "scan_date": meta.get("started_at") or now_iso(),
            "tools": [t for t in payload.get("tool_status", [])],
            "model": s.chat_deployment if s.llm_enabled else "offline reasoner (no LLM configured)",
            "prompt_version": s.prompt_version,
            "overall_risk": _risk(sev_counts),
            "counts_by_severity": {k: sev_counts.get(k, 0) for k in SEVERITIES},
            "counts_by_category": {k: cat_counts.get(k, 0) for k in CATEGORIES},
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "gate_result": meta.get("gate_result"),
            "narrative": summary_text,
        },
        "scope": {
            "files_scanned": meta.get("files_scanned", 0),
            "files_skipped": meta.get("files_skipped", [])[:200],
            "tools_used": sorted({t.get("tool") for t in payload.get("tool_status", []) if t.get("status") == "ok"}),
            "tools_unavailable": [t for t in payload.get("tool_status", []) if t.get("status") != "ok"],
            "knowledge_sources": KNOWLEDGE_SOURCES if s.use_rag else [],
            "limits": {"max_files": s.max_files, "max_llm_files": s.max_llm_files,
                       "max_tokens_per_file": s.max_tokens_per_file, "scan_timeout_seconds": s.scan_timeout_seconds,
                       "token_budget_per_scan": s.token_budget_per_scan},
            "candidates": payload.get("candidate_count", 0),
            "rejected_by_validation": payload.get("rejected_count", 0),
            "untrusted_instruction_markers": payload.get("injection_markers", []),
            "changed_files": meta.get("changed_files"),
        },
        "overview": {"matrix": matrix, "top_risky_files": top_files,
                     "new": status_counts.get("new", 0), "existing": status_counts.get("existing", 0),
                     "fixed": len(payload.get("fixed", []))},
        "findings": findings,
        "suppressed": payload.get("suppressed", []),
        "ai_review_notes": [{"title": a["title"], "file_path": a["file_path"], "start_line": a["start_line"],
                             "end_line": a["end_line"], "evidence": mask_secrets(a.get("evidence", "")),
                             "explanation": a["explanation"], "suggested_fix": a["suggested_fix"], "cwe": a.get("cwe"),
                             "justification": a.get("justification", "")} for a in payload.get("advisory", [])],
        "fixed": [{"title": p.get("title"), "file_path": p.get("file_path"), "start_line": p.get("start_line"),
                   "severity": p.get("severity")} for p in payload.get("fixed", [])],
        "dependencies": [{"report_id": f["report_id"], "title": f["title"], "file_path": f["file_path"],
                          "line": f["start_line"], "fix": f["suggested_fix"]} for f in dependencies],
        "secrets": [{"report_id": f["report_id"], "title": f["title"], "file_path": f["file_path"],
                     "line": f["start_line"], "evidence": f["evidence"]} for f in secrets],
        "code_quality": {"smell_count": len(smells), "by_rule": dict(smell_rules.most_common()),
                         "by_file": dict(smell_files.most_common()),
                         "maintainability_index": _maintainability(meta.get("files_scanned", 1), smells)},
        "recommendations": _recommendations(findings),
        "validation": None,
        "appendix": {
            "configuration": {"prompt_version": s.prompt_version, "rag": s.use_rag, "rag_top_k": s.rag_top_k,
                              "modes": s.mode_summary()},
            "limitations": [
                "Static analysis plus LLM reasoning; no dynamic testing (DAST) was performed.",
                "Primary language support is Python; JavaScript is covered by Semgrep rules only.",
                "Findings in files larger than the size limit or beyond MAX_FILES were not analysed.",
            ] + ([] if s.llm_enabled else ["Azure OpenAI was not configured: explanations come from analysers and the knowledge base, and validation used the deterministic offline reasoner."]),
            "removed_by_report_validation": [{"title": r.get("title"), "file_path": r.get("file_path"),
                                              "reason": r.get("removed_reason")} for r in removed],
        },
        "build_attempt": payload.get("attempt", 1),
    }
    report["_removed"] = removed
    sev = Counter(x["severity"] for x in report.get("findings", []))
    log_metric("report_built", "report", attempt=payload.get("attempt", 1), findings=len(report.get("findings", [])),
               critical=sev.get("critical", 0), major=sev.get("major", 0), minor=sev.get("minor", 0), info=sev.get("info", 0),
               removed=len(removed), defects_applied=len(defects))
    return report


def _maintainability(files: int, smells: list[dict]) -> int:
    penalty = sum({"minor": 3, "info": 1.5}.get(f["severity"], 1) for f in smells)
    return max(0, round(100 - penalty * 10 / max(1, files)))


def _recommendations(findings: list[dict]) -> dict:
    first = [f for f in findings if f["severity"] == "critical"]
    nxt = [f for f in findings if f["severity"] == "major"]
    backlog = [f for f in findings if f["severity"] in ("minor", "info")]

    def fmt(items):
        grouped = defaultdict(list)
        for f in items:
            grouped[f["title"]].append(f["report_id"])
        return [{"action": f"{title}: {next(x['suggested_fix'] for x in items if x['title'] == title)}", "findings": ids}
                for title, ids in grouped.items()]

    return {"fix_first": fmt(first), "fix_next": fmt(nxt), "backlog": fmt(backlog)}


def _summary_text(meta: dict, sev: Counter, cat: Counter, blocking: list[dict]) -> str:
    base = (f"CodeGuardian AI scanned {meta.get('files_scanned', 0)} files and confirmed {sum(sev.values())} findings: "
            f"{sev.get('critical', 0)} critical, {sev.get('major', 0)} major, {sev.get('minor', 0)} minor and "
            f"{sev.get('info', 0)} informational ({cat.get('vulnerability', 0)} vulnerabilities, {cat.get('bug', 0)} bugs, "
            f"{cat.get('error', 0)} errors, {cat.get('code_smell', 0)} code smells). ")
    if blocking:
        kinds = Counter(f["title"] for f in blocking).most_common(3)
        base += "Fix first: " + "; ".join(f"{t} (x{n})" for t, n in kinds) + "."
    else:
        base += "No blocking issues were found."
    if llm.enabled() and blocking:
        try:
            base = llm.complete("Rewrite this security scan summary for engineering managers in at most 3 sentences. "
                                "Keep every number exactly as given.", base)
        except Exception:  # noqa: BLE001
            pass
    return base


def strip_internal(report: dict) -> dict:
    return {k: v for k, v in report.items() if not k.startswith("_")}


_SLUG = re.compile(r"[^a-z0-9]+")
