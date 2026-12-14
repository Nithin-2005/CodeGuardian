"""Normalisers convert every analyser's native output into the shared Finding schema."""
from __future__ import annotations

import hashlib
from pathlib import Path

from common.models import Finding

from .rules import lookup

_DOWNGRADE = {"critical": "minor", "major": "minor", "minor": "info", "info": "info"}


def read_evidence(base: Path, rel: str, start: int, end: int) -> str:
    try:
        lines = (base / rel).read_text(errors="ignore").splitlines()
    except OSError:
        return ""
    start = max(1, start)
    end = min(len(lines), max(start, end))
    return "\n".join(lines[start - 1:end]).strip("\n")


def make_finding(*, base: Path, rule_id: str, tool: str, file_path: str, start: int, end: int | None = None,
                 title: str | None = None, detail: str | None = None, downgrade: bool = False,
                 confidence: float = 0.6, evidence: str | None = None, severity: str | None = None,
                 fix: str | None = None) -> dict | None:
    meta = lookup(rule_id)
    if meta is None:
        return None
    category, sev, cwe, owasp, default_title, default_fix = meta
    if severity:
        sev = severity
    if downgrade:
        sev = _DOWNGRADE[sev]
    end = end or start
    rel = file_path.replace("\\", "/")
    ev = evidence if evidence is not None else read_evidence(base, rel, start, min(end, start + 6))
    fid = hashlib.sha256(f"{tool}|{rule_id}|{rel}|{start}".encode()).hexdigest()[:10]
    explanation = detail or default_title
    finding = Finding(
        id=f"{tool}-{fid}",
        category=category,
        severity=sev,
        title=title or default_title,
        file_path=rel,
        start_line=start,
        end_line=max(end, start),
        evidence=ev,
        explanation=explanation,
        rule_id=rule_id,
        cwe=cwe,
        owasp=owasp,
        suggested_fix=fix or default_fix,
        confidence=confidence,
        validated=False,
        tool=tool,
    )
    return finding.model_dump(mode="json")
