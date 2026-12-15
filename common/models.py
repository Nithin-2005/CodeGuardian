"""Shared, typed contracts exchanged by every CodeGuardian AI agent (section 4.2)."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}

CWE_RE = re.compile(r"^CWE-\d{1,5}$")
OWASP_RE = re.compile(r"^A\d{2}:20\d{2}( .+)?$")


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False

    # --- extensions used by the pipeline (all optional, keep the spec fields first) ---
    tool: str | None = None  # which analyser / agent produced it
    sources: list[str] = Field(default_factory=list)  # RAG citations
    status: str = "new"  # new | existing | fixed (memory tagging, Phase 7)
    justification: str | None = None  # Code Validation Agent reasoning
    fingerprint: str | None = None

    @field_validator("end_line")
    @classmethod
    def _end_after_start(cls, v: int, info: Any) -> int:
        start = info.data.get("start_line", v)
        return max(v, start)

    def compute_fingerprint(self) -> str:
        """Stable identity: rule id + file path + normalised snippet hash (Phase 7)."""
        norm = re.sub(r"\s+", " ", self.evidence or "").strip().lower()
        raw = f"{self.rule_id or self.title}|{self.file_path}|{norm}"
        self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:24]
        return self.fingerprint

    @property
    def is_blocking(self) -> bool:
        return self.severity in (Severity.CRITICAL, Severity.MAJOR) and self.category in (
            Category.VULNERABILITY,
            Category.BUG,
            Category.ERROR,
        )


class FindingList(BaseModel):
    """Wrapper used for LLM structured output (a top-level list is not a JSON object)."""

    findings: list[Finding] = Field(default_factory=list)


class ScanRequest(BaseModel):
    repo: str = Field(description="Git URL, local path, or 'demo' for the seeded repository")
    ref: str = "main"
    mode: str = "full"  # full | pr
    files: list[str] | None = None  # restrict to these files (PR mode)
    pr: dict[str, Any] | None = None  # PR metadata when mode == pr


class ValidationDefect(BaseModel):
    check: str
    message: str
    finding_id: str | None = None


class ReportValidation(BaseModel):
    status: str  # approved | defects
    defects: list[ValidationDefect] = Field(default_factory=list)
    checks_performed: list[str] = Field(default_factory=list)
    validator: str = "local"
    judgement_notes: list[str] = Field(default_factory=list)


class GateDecision(BaseModel):
    decision: str  # BLOCK | APPROVE | APPROVE_WITH_WARNINGS
    reason: str
    blocking: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    check_conclusion: str = "failure"  # success | failure
    review_event: str = "REQUEST_CHANGES"  # APPROVE | REQUEST_CHANGES
    fail_closed: bool = False


class Feedback(BaseModel):
    repo: str
    fingerprint: str
    decision: str  # false_positive | accepted_risk | fixed
    user: str
    reason: str = ""
    finding_title: str = ""
    file_path: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Override(BaseModel):
    scan_id: str
    user: str
    reason: str
    approved: bool = True  # False: the reviewer confirmed the block ("Keep blocked")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
