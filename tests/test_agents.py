"""Agent level: each agent against fixed inputs."""
import copy

from common import memory
from common.models import Feedback
from services.report_validator_agent.agent import validate_report
from services.validator_agent.agent import validate_findings

REAL = {
    "id": "t-1", "category": "vulnerability", "severity": "critical", "title": "SQL injection through string-built query",
    "file_path": "app/db/users.py", "start_line": 15, "end_line": 15,
    "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name", "explanation": "x", "rule_id": "B608",
    "cwe": "CWE-89", "suggested_fix": "parameterise", "tool": "bandit", "confidence": 0.6,
}


def test_validator_rejects_nonexistent_snippet(demo_workspace):
    fake = {**REAL, "id": "t-2", "evidence": "cursor.execute(user_supplied_sql)"}
    res = validate_findings({"repo": demo_workspace, "findings": [REAL, fake]})
    assert [f["id"] for f in res["validated"]] == ["t-1"]
    assert any("evidence not found" in (r.get("justification") or "") for r in res["rejected"])


def test_validator_rejects_hallucinated_path_and_lines(demo_workspace):
    res = validate_findings({"repo": demo_workspace, "findings": [{**REAL, "file_path": "app/nope.py"},
                                                                  {**REAL, "start_line": 900, "end_line": 901}]})
    assert not res["validated"] and len(res["rejected"]) == 2


def test_validator_rejects_decoys(demo_workspace):
    literal = {**REAL, "id": "d1", "file_path": "app/db/orders.py", "start_line": 19, "end_line": 19,
               "evidence": 'cursor.execute(f"SELECT COUNT(*) FROM {ORDERS_TABLE}")'}
    etag = {**REAL, "id": "d2", "file_path": "app/utils/cache.py", "start_line": 8, "end_line": 8, "rule_id": "B324",
            "cwe": "CWE-327", "severity": "major", "evidence": "return hashlib.md5(body).hexdigest()"}
    res = validate_findings({"repo": demo_workspace, "findings": [literal, etag]})
    assert not res["validated"]


def test_validator_confirms_reachable_injection_with_high_confidence(demo_workspace):
    res = validate_findings({"repo": demo_workspace, "findings": [REAL]})
    f = res["validated"][0]
    assert f["validated"] and f["confidence"] >= 0.9 and "routes.py" in f["justification"]


def test_validator_suppresses_feedback(demo_workspace):
    repo_key = "suppression-test-repo"
    first = validate_findings({"repo": demo_workspace, "repo_key": repo_key, "findings": [REAL]})["validated"][0]
    memory.add_feedback(Feedback(repo=repo_key, fingerprint=first["fingerprint"], decision="false_positive", user="dev",
                                 reason="test"))
    res = validate_findings({"repo": demo_workspace, "repo_key": repo_key, "findings": [REAL]})
    assert not res["validated"] and res["suppressed"][0]["suppressed_by"] == "dev"


def test_report_validator_approves_good_and_catches_corrupted_report(demo_scan):
    state = demo_scan["state"]
    good = state["report_draft"]
    assert validate_report({"repo": state["workspace"], "report": good})["status"] == "approved"
    bad = copy.deepcopy(good)
    bad["findings"][0]["file_path"] = "app/fake_module.py"  # hallucinated path
    bad["executive_summary"]["counts_by_severity"]["critical"] += 1  # wrong count
    bad["findings"][1]["cwe"] = "CWE-ABC"
    res = validate_report({"repo": state["workspace"], "report": bad})
    checks = {d["check"] for d in res["defects"]}
    assert res["status"] == "defects" and {"path_exists", "summary_counts", "cwe_format"} <= checks
