"""Unit level: schema validation, severity mapping, gate policy, signatures, secret masking."""
import pytest
from pydantic import ValidationError

from common.logging import mask_secrets
from common.models import Finding
from mcp_servers.analysis_mcp.normalisers.rules import RULES
from services.orchestrator.webhook import verify_signature
from services.pr_gate_agent.policy import decide

SAMPLE = {
    "id": "CG-0007", "category": "vulnerability", "severity": "critical",
    "title": "SQL injection through string-formatted query", "file_path": "app/db/users.py",
    "start_line": 42, "end_line": 47, "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
    "explanation": "User-controlled input is concatenated into the SQL statement.", "rule_id": "B608",
    "cwe": "CWE-89", "owasp": "A03:2021 Injection",
    "suggested_fix": "cursor.execute(\"SELECT * FROM users WHERE name = %s\", (name,))",
}


def f(sev, cat="vulnerability", **kw):
    return {**SAMPLE, "severity": sev, "category": cat, **kw}


def test_finding_validates_sample_json():
    finding = Finding.model_validate(SAMPLE)
    assert finding.cwe == "CWE-89" and finding.validated is False and finding.confidence == 0.0
    assert finding.is_blocking


def test_finding_rejects_bad_enum():
    with pytest.raises(ValidationError):
        Finding.model_validate({**SAMPLE, "severity": "catastrophic"})


def test_fingerprint_is_stable_and_whitespace_insensitive():
    a = Finding.model_validate(SAMPLE).compute_fingerprint()
    b = Finding.model_validate({**SAMPLE, "evidence": "  " + SAMPLE["evidence"].replace(" ", "   "), "start_line": 50,
                                "end_line": 51}).compute_fingerprint()
    assert a == b  # line moves do not change identity


def test_severity_mapping_follows_taxonomy():
    assert RULES["B608"][:3] == ("vulnerability", "critical", "CWE-89")
    assert RULES["B105"][1] == "critical"  # hard-coded secrets
    assert RULES["B324"][1] == "major"  # weak crypto
    assert RULES["DEP-VULN"][1] == "major"  # vulnerable dependency with known fix
    assert RULES["F401"][:2] == ("code_smell", "info")


def test_gate_blocks_on_one_critical_finding():
    d = decide([f("critical")])
    assert d.decision == "BLOCK" and d.check_conclusion == "failure" and d.review_event == "REQUEST_CHANGES"


def test_gate_blocks_on_major_bug():
    assert decide([f("major", "bug")]).decision == "BLOCK"


def test_gate_approves_with_warnings_for_minor_and_smells():
    d = decide([f("minor"), f("info", "code_smell"), f("major", "code_smell")])
    assert d.decision == "APPROVE_WITH_WARNINGS" and d.check_conclusion == "success" and d.review_event == "APPROVE"


def test_gate_approves_clean_pr():
    assert decide([]).decision == "APPROVE"


def test_gate_fails_closed():
    assert decide([], scan_ok=False).decision == "BLOCK"
    d = decide([], report_status="defects")
    assert d.decision == "BLOCK" and d.fail_closed


def test_webhook_signature():
    body = b'{"action":"opened"}'
    import hashlib
    import hmac
    good = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature("s3cret", body, good)
    assert not verify_signature("s3cret", body + b" ", good)  # body altered
    assert not verify_signature("s3cret", body, "")
    assert not verify_signature("", body, good)


def test_secret_masking():
    masked = mask_secrets('DB_PASSWORD = "Sup3rS3cretPassw0rd!" key=AKIAQ3EGRSTUVWXY2345')
    assert "Sup3rS3cretPassw0rd!" not in masked and "AKIAQ3EGRSTUVWXY2345" not in masked
