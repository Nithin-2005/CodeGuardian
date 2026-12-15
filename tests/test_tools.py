"""Tool level: MCP servers return correct, normalised output; sandbox is enforced."""
import pytest

from common import mcp_client
from common.mcp_client import MCPToolError
from common.models import Finding


def test_repo_mcp_lists_and_reads_line_range(demo_workspace):
    files = mcp_client.call("repo", "list_files", {"repo": demo_workspace, "pattern": "**/*.py"})
    assert "app/db/users.py" in files
    text = mcp_client.call("repo", "read_file", {"repo": demo_workspace, "path": "app/db/users.py", "start": 15, "end": 16})
    assert text.splitlines()[0].startswith("15: ") and "SELECT * FROM users" in text


@pytest.mark.parametrize("path", ["../../etc/passwd", "..\\..\\Windows\\win.ini", "/etc/passwd"])
def test_repo_mcp_rejects_path_traversal(demo_workspace, path):
    with pytest.raises(MCPToolError):
        mcp_client.call("repo", "read_file", {"repo": demo_workspace, "path": path})


def test_repo_mcp_rejects_workspace_escape():
    with pytest.raises(MCPToolError):
        mcp_client.call("repo", "list_files", {"repo": "../.."})


def test_repo_mcp_rejects_bad_refs():
    with pytest.raises(MCPToolError):
        mcp_client.call("repo", "clone_repo", {"source": "https://github.com/x/y.git", "ref": "--upload-pack=evil"})


def test_run_bandit_output_maps_to_findings(demo_workspace):
    out = mcp_client.call("analysis", "run_bandit", {"repo": demo_workspace})
    assert out["status"]["status"] == "ok"
    findings = [Finding.model_validate(x) for x in out["findings"]]
    assert any(x.rule_id == "B608" and x.cwe == "CWE-89" and x.file_path == "app/db/users.py" for x in findings)
    assert all(x.evidence for x in findings)


def test_analysis_tools_normalise_everything(demo_workspace):
    out = mcp_client.call("analysis", "run_all", {"repo": demo_workspace})
    tools = {s["tool"]: s["status"] for s in out["status"]}
    assert tools["bandit"] == "ok" and tools["ruff"] == "ok" and tools["codeguardian-rules"] == "ok"
    rules = {f["rule_id"] for f in out["findings"]}
    assert {"SECRET", "B301", "DEP-VULN", "CG-B001", "CG-B002", "CG-B003", "B006"} <= rules
    for raw in out["findings"]:
        Finding.model_validate(raw)


def test_github_mcp_simulated_without_credentials():
    res = mcp_client.call("github", "submit_review", {"owner": "o", "repo": "r", "number": 1, "event": "APPROVE", "body": "ok"})
    assert res["simulated"] is True
    with pytest.raises(MCPToolError):
        mcp_client.call("github", "submit_review", {"owner": "o", "repo": "r", "number": 1, "event": "MERGE", "body": "x"})


def test_rag_retrieval_quality():
    import json
    from pathlib import Path

    from rag.retrieve import retrieve

    queries = json.loads((Path(__file__).resolve().parent.parent / "rag" / "eval_queries.json").read_text())
    hits = sum(q["expect"] in [h["cwe_id"] for h in retrieve(q["query"], k=5)] for q in queries)
    assert hits >= 9  # Phase 4 checkpoint: at least 9 of 10
    top = retrieve("How should SQL queries be built safely in Python?", k=3)
    assert all(h["source"] for h in top)


def test_github_mcp_token_mode_uses_commit_status_and_comment_fallback(monkeypatch):
    """A personal token cannot write check runs or approve its own PR: fall back to a commit
    status and a COMMENT review, keeping the decision visible and enforceable."""
    from common.config import get_settings
    from mcp_servers.github_mcp import server as gh

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    get_settings.cache_clear()
    calls = []

    class _Resp:
        def json(self):
            return {"id": 7}

    def fake_req(method, owner, repo, path, write=False, **kw):
        calls.append((method, path, kw.get("json", {})))
        if path.endswith("/reviews") and kw["json"]["event"] != "COMMENT":
            raise gh.ToolError("GitHub API 422: Can not request changes on your own pull request")
        return _Resp()

    monkeypatch.setattr(gh, "_req", fake_req)
    try:
        sha = "a" * 40
        check = gh.create_check_run("o", "r", sha, "http://localhost:8000/#/scans/x")
        assert check["kind"] == "commit_status" and calls[-1][:2] == ("POST", f"/statuses/{sha}")
        assert calls[-1][2]["state"] == "pending" and "target_url" not in calls[-1][2]
        gh.update_check_run("o", "r", check["id"], "failure", "Blocked", "summary")
        assert calls[-1][2]["state"] == "failure" and calls[-1][2]["context"] == "CodeGuardian AI"
        review = gh.submit_review("o", "r", 1, "REQUEST_CHANGES", "body", sha)
        assert review["event"] == "COMMENT" and "Changes requested" in calls[-1][2]["body"]
    finally:
        get_settings.cache_clear()


def test_github_mcp_simulated_prs_never_call_github_even_with_a_token(monkeypatch):
    from common.config import get_settings
    from mcp_servers.github_mcp import server as gh

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    get_settings.cache_clear()
    monkeypatch.setattr(gh, "_req", lambda *a, **k: (_ for _ in ()).throw(AssertionError("called GitHub")))
    try:
        assert gh.create_check_run("demo", "acme-shop", "sim1", simulate=True)["simulated"] is True
        assert gh.update_check_run("demo", "acme-shop", 1, "failure", "t", "s", simulate=True)["simulated"] is True
        assert gh.submit_review("demo", "acme-shop", 1, "REQUEST_CHANGES", "b", simulate=True)["simulated"] is True
    finally:
        get_settings.cache_clear()


def test_github_mcp_opens_a_real_pull_request(monkeypatch):
    """create_branch -> put_file -> create_pull_request call the right GitHub endpoints."""
    from common.config import get_settings
    from mcp_servers.github_mcp import server as gh

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    get_settings.cache_clear()
    calls = []

    class _Resp:
        def __init__(self, data):
            self._d = data

        def json(self):
            return self._d

    def fake_req(method, owner, repo, path, write=False, **kw):
        calls.append((method, path))
        if path.startswith("/git/ref/heads/"):
            return _Resp({"object": {"sha": "b" * 40}})
        if method == "GET" and path.startswith("/contents/"):
            raise gh.ToolError("GitHub API 404: Not Found")  # new file
        if path.startswith("/contents/"):
            return _Resp({"commit": {"sha": "c" * 40}})
        if path == "/pulls":
            return _Resp({"number": 3, "title": kw["json"]["title"], "html_url": "https://github.com/o/r/pull/3",
                          "state": "open", "user": {"login": "me"},
                          "head": {"sha": "c" * 40, "ref": kw["json"]["head"], "repo": {"clone_url": "https://github.com/o/r.git"}},
                          "base": {"ref": "main"}})
        return _Resp({})

    monkeypatch.setattr(gh, "_req", fake_req)
    try:
        assert gh.create_branch("o", "r", "codeguardian/pr-1")["base_sha"] == "b" * 40
        assert gh.put_file("o", "r", "codeguardian/pr-1", "app/x.py", "print(1)\n", "msg")["commit_sha"] == "c" * 40
        pr = gh.create_pull_request("o", "r", "codeguardian/pr-1", "main", "Add x")
        assert pr["number"] == 3 and pr["head_sha"] == "c" * 40 and pr["clone_url"].endswith("/o/r.git")
        assert ("POST", "/git/refs") in calls and ("PUT", "/contents/app/x.py") in calls
        with pytest.raises(gh.ToolError):
            gh.put_file("o", "r", "b", "../etc/passwd", "x", "m")
        with pytest.raises(gh.ToolError):
            gh.create_branch("o", "r", "-bad")
    finally:
        get_settings.cache_clear()
