"""Mechanical report checks (Phase 6B) - plain Python, never the LLM."""
from __future__ import annotations

import re
from collections import Counter

from common import mcp_client
from common.logging import mask_secrets
from common.models import CWE_RE, OWASP_RE, ValidationDefect

AGENT = "report-validator-agent"
REQUIRED = ("report_id", "category", "severity", "title", "file_path", "start_line", "end_line", "evidence",
            "explanation", "suggested_fix")
SEVERITIES = ("critical", "major", "minor", "info")
CATEGORIES = ("vulnerability", "bug", "error", "code_smell")
CHECKS = ["required_fields", "valid_enums", "path_exists", "line_range", "evidence_present", "summary_counts",
          "category_counts", "overview_matrix", "blocking_count", "duplicate", "cwe_format", "owasp_format",
          "unique_ids"]


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def run_checks(repo: str, report: dict) -> list[ValidationDefect]:
    defects: list[ValidationDefect] = []
    findings = report.get("findings", [])
    es = report.get("executive_summary", {})
    file_info: dict[str, dict] = {}
    seen_keys: set[tuple] = set()
    ids = Counter(f.get("report_id") for f in findings)

    for f in findings:
        fid = f.get("report_id") or f.get("id")
        missing = [k for k in REQUIRED if f.get(k) in (None, "")]
        if missing:
            defects.append(ValidationDefect(check="required_fields", finding_id=fid, message=f"missing {', '.join(missing)}"))
        if f.get("severity") not in SEVERITIES or f.get("category") not in CATEGORIES:
            defects.append(ValidationDefect(check="valid_enums", finding_id=fid, message="invalid severity or category"))
        path = f.get("file_path") or ""
        if path not in file_info:
            file_info[path] = mcp_client.call("repo", "file_info", {"repo": repo, "path": path}, caller=AGENT)
        info = file_info[path]
        if not info["exists"]:
            defects.append(ValidationDefect(check="path_exists", finding_id=fid, message=f"{path} does not exist in the repository"))
            continue
        start, end = int(f.get("start_line") or 0), int(f.get("end_line") or 0)
        if not (1 <= start <= end <= info["lines"]):
            defects.append(ValidationDefect(check="line_range", finding_id=fid,
                                            message=f"lines {start}-{end} outside {path} (1-{info['lines']})"))
            continue
        window = mcp_client.call("repo", "read_file", {"repo": repo, "path": path, "start": max(1, start - 2),
                                                        "end": end + 2, "numbered": False}, caller=AGENT)
        window_n = _norm(mask_secrets(window)) + " " + _norm(window)
        ev = [_norm(line) for line in (f.get("evidence") or "").splitlines() if _norm(line)]
        if not ev or any(e not in window_n for e in ev):
            defects.append(ValidationDefect(check="evidence_present", finding_id=fid,
                                            message=f"evidence snippet not found at {path}:{start}-{end}"))
        key = (path, start, f.get("rule_id") or f.get("title"))
        if key in seen_keys:
            defects.append(ValidationDefect(check="duplicate", finding_id=fid, message=f"duplicate of another finding at {path}:{start}"))
        seen_keys.add(key)
        if f.get("cwe") and not CWE_RE.match(f["cwe"]):
            defects.append(ValidationDefect(check="cwe_format", finding_id=fid, message=f"malformed CWE id {f['cwe']!r}"))
        if f.get("owasp") and not OWASP_RE.match(f["owasp"]):
            defects.append(ValidationDefect(check="owasp_format", finding_id=fid, message=f"malformed OWASP id {f['owasp']!r}"))

    for rid, n in ids.items():
        if n > 1:
            defects.append(ValidationDefect(check="unique_ids", finding_id=rid, message=f"report id {rid} used {n} times"))

    sev = Counter(f.get("severity") for f in findings)
    cat = Counter(f.get("category") for f in findings)
    reported_sev = es.get("counts_by_severity", {})
    if any(reported_sev.get(k, 0) != sev.get(k, 0) for k in SEVERITIES):
        defects.append(ValidationDefect(check="summary_counts", message=f"summary severity counts {reported_sev} != details {dict(sev)}"))
    reported_cat = es.get("counts_by_category", {})
    if any(reported_cat.get(k, 0) != cat.get(k, 0) for k in CATEGORIES):
        defects.append(ValidationDefect(check="category_counts", message=f"summary category counts {reported_cat} != details {dict(cat)}"))
    if es.get("total_findings") != len(findings):
        defects.append(ValidationDefect(check="summary_counts", message=f"total_findings {es.get('total_findings')} != {len(findings)}"))
    matrix = report.get("overview", {}).get("matrix", {})
    if sum(sum(row.values()) for row in matrix.values()) != len(findings):
        defects.append(ValidationDefect(check="overview_matrix", message="overview matrix total does not match details"))
    blocking = sum(1 for f in findings if f.get("severity") in ("critical", "major") and f.get("category") != "code_smell")
    if es.get("blocking_findings") != blocking:
        defects.append(ValidationDefect(check="blocking_count", message=f"blocking count {es.get('blocking_findings')} != {blocking}"))
    return defects
