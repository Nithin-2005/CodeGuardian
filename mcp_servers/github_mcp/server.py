"""github-mcp: GitHub pull-request tools exposed over MCP.

Tools: get_pr_files, get_pr_diff, get_file_content, create_check_run, update_check_run,
submit_review, post_comment, get_pull_request, create_branch, put_file, create_pull_request.

Auth: a GitHub App (GITHUB_APP_ID + GITHUB_PRIVATE_KEY, installation token minted per
call) or a fine-grained token (GITHUB_TOKEN). Read tools may use GITHUB_READ_TOKEN so
write scope stays separate (least privilege). Without credentials the server runs in
*simulated* mode and records the actions it would have taken, so the PR gate can be
demonstrated end to end locally."""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import httpx  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from common.config import get_settings  # noqa: E402

mcp = MCPServer("github-mcp", instructions="GitHub PR files, diff, check runs and reviews.")
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
CHECK_NAME = "CodeGuardian AI"
_token_cache: dict[int, tuple[str, float]] = {}


def _sim_log() -> Path:
    return get_settings().data_dir / "github_simulated_actions.jsonl"


def _simulated() -> bool:
    s = get_settings()
    return not (s.github_token or (s.github_app_id and s.github_private_key))


def _token_mode() -> bool:
    """A personal token, not a GitHub App. GitHub only lets Apps write check runs, so in this mode
    the 'CodeGuardian AI' result is published as a commit status (also usable in branch protection)."""
    s = get_settings()
    return bool(s.github_token) and not (s.github_app_id and s.github_private_key)


def _status_map() -> Path:
    return get_settings().data_dir / "github_status_map.json"


def _remember_status(sha: str, details_url: str) -> int:
    path = _status_map()
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    status_id = int(sha[:12], 16)
    data[str(status_id)] = {"sha": sha, "details_url": details_url}
    path.write_text(json.dumps(data), encoding="utf-8")
    return status_id


def _lookup_status(status_id: int) -> dict:
    path = _status_map()
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if str(status_id) not in data:
        raise ToolError("Unknown check id")
    return data[str(status_id)]


def _post_status(owner: str, repo: str, sha: str, state: str, description: str, details_url: str) -> None:
    body = {"state": state, "context": CHECK_NAME, "description": description[:140]}
    if details_url.startswith("https://"):  # GitHub only links to public URLs
        body["target_url"] = details_url
    _req("POST", owner, repo, f"/statuses/{sha}", write=True, json=body)


def _record(action: str, payload: dict) -> dict:
    entry = {"ts": time.time(), "action": action, **payload}
    with _sim_log().open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return {"simulated": True, "action": action, "id": int(entry["ts"] * 1000) % 10_000_000}


def _app_jwt() -> str:
    import jwt  # PyJWT

    s = get_settings()
    now = int(time.time())
    key = s.github_private_key.replace("\\n", "\n")
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, key, algorithm="RS256")


def _installation_token(owner: str, repo: str) -> str:
    resp = httpx.get(f"{API}/repos/{owner}/{repo}/installation",
                     headers={"Authorization": f"Bearer {_app_jwt()}", "Accept": "application/vnd.github+json"}, timeout=20)
    resp.raise_for_status()
    inst_id = resp.json()["id"]
    cached = _token_cache.get(inst_id)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    tok = httpx.post(f"{API}/app/installations/{inst_id}/access_tokens",
                     headers={"Authorization": f"Bearer {_app_jwt()}", "Accept": "application/vnd.github+json"}, timeout=20)
    tok.raise_for_status()
    token = tok.json()["token"]
    _token_cache[inst_id] = (token, time.time() + 3000)
    return token


def _headers(owner: str, repo: str, write: bool) -> dict:
    s = get_settings()
    if s.github_app_id and s.github_private_key:
        token = _installation_token(owner, repo)
    elif not write and s.github_read_token:
        token = s.github_read_token
    else:
        token = s.github_token
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def _req(method: str, owner: str, repo: str, path: str, write: bool = False, **kw) -> httpx.Response:
    if "/" in owner or "/" in repo or ".." in path:
        raise ToolError("Invalid repository coordinates")
    resp = httpx.request(method, f"{API}/repos/{owner}/{repo}{path}", headers={**_headers(owner, repo, write),
                         **kw.pop("headers", {})}, timeout=30, **kw)
    if resp.status_code >= 400:
        raise ToolError(f"GitHub API {resp.status_code}: {resp.text[:200]}")
    return resp


@mcp.tool()
def get_pr_files(owner: str, repo: str, number: int) -> list[dict]:
    """List files changed in a pull request (filename, status, additions, deletions, patch)."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    out, page = [], 1
    while True:
        r = _req("GET", owner, repo, f"/pulls/{number}/files", params={"per_page": 100, "page": page}).json()
        out += [{"filename": f["filename"], "status": f["status"], "additions": f["additions"],
                 "deletions": f["deletions"], "patch": f.get("patch", "")[:20000]} for f in r]
        if len(r) < 100:
            return out
        page += 1


@mcp.tool()
def get_pr_diff(owner: str, repo: str, number: int) -> str:
    """Return the unified diff of a pull request."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    return _req("GET", owner, repo, f"/pulls/{number}", headers={"Accept": "application/vnd.github.diff"}).text[:500000]


@mcp.tool()
def get_file_content(owner: str, repo: str, path: str, ref: str) -> str:
    """Return a file's content at a ref (used to scan PR head files)."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    return _req("GET", owner, repo, f"/contents/{path}", params={"ref": ref},
                headers={"Accept": "application/vnd.github.raw"}).text


@mcp.tool()
def create_check_run(owner: str, repo: str, head_sha: str, details_url: str = "", simulate: bool = False) -> dict:
    """Create the 'CodeGuardian AI' check run with status in_progress."""
    body = {"name": CHECK_NAME, "head_sha": head_sha, "status": "in_progress",
            "output": {"title": "CodeGuardian AI scan in progress", "summary": "Scanning changed files..."}}
    if details_url:
        body["details_url"] = details_url
    if simulate or _simulated():
        return _record("create_check_run", {"repo": f"{owner}/{repo}", **body})
    if _token_mode():
        if not head_sha:
            raise ToolError("head_sha is required")
        _post_status(owner, repo, head_sha, "pending", "Scanning changed files...", details_url)
        return {"id": _remember_status(head_sha, details_url), "kind": "commit_status"}
    return {"id": _req("POST", owner, repo, "/check-runs", write=True, json=body).json()["id"]}


@mcp.tool()
def update_check_run(owner: str, repo: str, check_run_id: int, conclusion: str, title: str, summary: str,
                     annotations: list[dict] | None = None, simulate: bool = False) -> dict:
    """Complete the check run with success/failure, a summary and line annotations (max 50)."""
    if conclusion not in ("success", "failure", "neutral", "cancelled", "action_required"):
        raise ToolError("Invalid conclusion")
    body = {"status": "completed", "conclusion": conclusion,
            "output": {"title": title[:250], "summary": summary[:60000], "annotations": (annotations or [])[:50]}}
    if simulate or _simulated():
        return _record("update_check_run", {"repo": f"{owner}/{repo}", "check_run_id": check_run_id, **body})
    if _token_mode():
        st = _lookup_status(check_run_id)
        state = {"success": "success", "neutral": "success", "failure": "failure"}.get(conclusion, "error")
        _post_status(owner, repo, st["sha"], state, title, st["details_url"])
        return {"id": check_run_id, "conclusion": conclusion, "kind": "commit_status"}
    _req("PATCH", owner, repo, f"/check-runs/{check_run_id}", write=True, json=body)
    return {"id": check_run_id, "conclusion": conclusion}


@mcp.tool()
def submit_review(owner: str, repo: str, number: int, event: str, body: str, commit_id: str = "",
                  simulate: bool = False) -> dict:
    """Submit a PR review: APPROVE or REQUEST_CHANGES (or COMMENT) with a summary body."""
    if event not in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
        raise ToolError("Invalid review event")
    payload = {"event": event, "body": body[:65000]}
    if commit_id:
        payload["commit_id"] = commit_id
    if simulate or _simulated():
        return _record("submit_review", {"repo": f"{owner}/{repo}", "number": number, **payload})
    try:
        return {"id": _req("POST", owner, repo, f"/pulls/{number}/reviews", write=True, json=payload).json()["id"]}
    except ToolError as exc:
        # GitHub refuses APPROVE / REQUEST_CHANGES on your own pull request (a personal token acts as
        # you). The decision is still enforced by the status check, so post the review as a comment.
        if event == "COMMENT" or "422" not in str(exc):
            raise
        label = "Approved" if event == "APPROVE" else "Changes requested"
        payload = {**payload, "event": "COMMENT", "body": f"**CodeGuardian AI decision: {label}**\n\n{body}"[:65000]}
        return {"id": _req("POST", owner, repo, f"/pulls/{number}/reviews", write=True, json=payload).json()["id"],
                "event": "COMMENT", "requested_event": event}


@mcp.tool()
def post_comment(owner: str, repo: str, number: int, body: str, simulate: bool = False) -> dict:
    """Post a comment on the pull request conversation."""
    if simulate or _simulated():
        return _record("post_comment", {"repo": f"{owner}/{repo}", "number": number, "body": body[:65000]})
    return {"id": _req("POST", owner, repo, f"/issues/{number}/comments", write=True, json={"body": body[:65000]}).json()["id"]}


def _pr_info(owner: str, repo: str, pr: dict) -> dict:
    head_repo = (pr.get("head") or {}).get("repo") or {}
    return {"owner": owner, "repo": repo, "number": pr["number"], "title": pr.get("title", ""),
            "head_sha": pr["head"]["sha"], "head_ref": pr["head"]["ref"], "base_ref": pr["base"]["ref"],
            "html_url": pr.get("html_url"), "state": pr.get("state"), "author": (pr.get("user") or {}).get("login"),
            "clone_url": head_repo.get("clone_url") or f"https://github.com/{owner}/{repo}.git"}


@mcp.tool()
def get_pull_request(owner: str, repo: str, number: int) -> dict:
    """Return a pull request's head/base refs, head SHA, title, state and URL."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    return _pr_info(owner, repo, _req("GET", owner, repo, f"/pulls/{int(number)}").json())


@mcp.tool()
def create_branch(owner: str, repo: str, branch: str, base: str = "main") -> dict:
    """Create a branch from the tip of `base`."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", branch) or ".." in branch or branch.startswith(("-", "/")):
        raise ToolError("Invalid branch name")
    sha = _req("GET", owner, repo, f"/git/ref/heads/{base}").json()["object"]["sha"]
    _req("POST", owner, repo, "/git/refs", write=True, json={"ref": f"refs/heads/{branch}", "sha": sha})
    return {"branch": branch, "base": base, "base_sha": sha}


@mcp.tool()
def put_file(owner: str, repo: str, branch: str, path: str, content: str, message: str) -> dict:
    """Create or update one text file on a branch (one commit). Returns the new commit SHA."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    path = path.strip().lstrip("/")
    if not path or ".." in path.split("/") or path.startswith(".git/") or len(content) > 1_000_000:
        raise ToolError("Invalid file path or content too large")
    body = {"message": message[:200], "branch": branch, "content": base64.b64encode(content.encode()).decode()}
    try:  # an existing file needs its blob SHA to be updated
        body["sha"] = _req("GET", owner, repo, f"/contents/{path}", params={"ref": branch}).json()["sha"]
    except ToolError:
        pass
    res = _req("PUT", owner, repo, f"/contents/{path}", write=True, json=body).json()
    return {"path": path, "commit_sha": res["commit"]["sha"]}


@mcp.tool()
def create_pull_request(owner: str, repo: str, head: str, base: str, title: str, body: str = "") -> dict:
    """Open a pull request from branch `head` into `base`."""
    if _simulated():
        raise ToolError("GitHub credentials not configured")
    pr = _req("POST", owner, repo, "/pulls", write=True,
              json={"title": title[:250], "head": head, "base": base, "body": body[:60000]}).json()
    return _pr_info(owner, repo, pr)


if __name__ == "__main__":
    import uvicorn

    from common.mcp_http import build_http_app

    uvicorn.run(build_http_app(mcp, "github-mcp"), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")),
                access_log=False)  # JSON access lines with trace ids come from common/logging.py
