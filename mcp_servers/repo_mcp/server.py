"""repo-mcp: sandboxed, read-only repository access exposed as MCP tools (section 4.7).

Tools: clone_repo, list_files, read_file, search_code, get_file_hash, file_info,
create_pr_workspace. Every path is resolved inside the workspace root; anything that
escapes it (path traversal, absolute paths, symlinks out of the sandbox) is rejected.
Scanned code is never executed."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from common.config import get_settings  # noqa: E402

mcp = MCPServer("repo-mcp", instructions="Read-only, sandboxed access to cloned repositories.")

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", ".tox", "site-packages"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
DEPENDENCY_FILES = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile", "package.json",
                    "setup.py", "setup.cfg"}
DEMO_REPO = ROOT_DIR / "evaluation" / "seeded_repo"
_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _root() -> Path:
    return get_settings().work_dir


def _safe(path: str) -> Path:
    """Resolve `path` inside the workspace root or refuse."""
    if "\x00" in path:
        raise ToolError("Invalid path")
    root = _root().resolve()
    p = (root / path).resolve()
    if root != p and root not in p.parents:
        raise ToolError("Path outside workspace")
    return p


def _repo_file(repo: str, path: str) -> Path:
    base = _safe(repo)
    p = (base / path).resolve()
    if base != p and base not in p.parents:
        raise ToolError("Path outside repository")
    return p


def _workspace_id(source: str, ref: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", source.rstrip("/").split("/")[-1].removesuffix(".git"))[:40] or "repo"
    return f"{slug}-{hashlib.sha256(f'{source}@{ref}'.encode()).hexdigest()[:10]}"


def _git(args: list[str], cwd: Path | None = None, timeout: int = 180) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if out.returncode != 0:
        raise ToolError(f"git {args[0]} failed: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


def _iter_files(base: Path):
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            yield Path(dirpath) / name


@mcp.tool()
def clone_repo(source: str, ref: str = "main") -> dict:
    """Clone a repository (https URL), copy a local path (dev only) or the seeded demo
    repository ('demo') into the sandbox. Returns the workspace id and commit."""
    if not _REF_RE.match(ref) or ref.startswith("-"):
        raise ToolError("Invalid ref")
    ws = _workspace_id(source, ref)
    dest = _safe(ws)
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    commit = "working-copy"
    if source == "demo":
        shutil.copytree(DEMO_REPO, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        commit = "seeded-" + hashlib.sha256(b"".join(sorted(p.read_bytes() for p in _iter_files(dest)))).hexdigest()[:12]
    elif source.startswith("https://"):
        if any(c in source for c in (" ", "\n", ";", "`")):
            raise ToolError("Invalid repository URL")
        token = get_settings().github_read_token
        auth = ["-c", f"http.extraheader=AUTHORIZATION: bearer {token}"] if token else []
        if _SHA_RE.match(ref):
            dest.mkdir(parents=True)
            _git(["init", "-q"], cwd=dest)
            _git(["remote", "add", "origin", source], cwd=dest)
            _git([*auth, "fetch", "-q", "--depth", "1", "origin", ref], cwd=dest)
            _git(["checkout", "-q", "FETCH_HEAD"], cwd=dest)
        else:
            _git([*auth, "clone", "-q", "--depth", "1", "--branch", ref, "--", source, str(dest)])
        commit = _git(["rev-parse", "HEAD"], cwd=dest)
    else:
        if os.environ.get("ALLOW_LOCAL_PATHS", "true").lower() != "true":
            raise ToolError("Local paths are disabled; use an https URL")
        src = Path(source).expanduser().resolve()
        if not src.is_dir():
            raise ToolError("Local path not found")
        shutil.copytree(src, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        try:
            commit = _git(["rev-parse", "HEAD"], cwd=src)
        except Exception:
            commit = "working-copy"
    files = [str(p.relative_to(dest)).replace("\\", "/") for p in _iter_files(dest)]
    return {"repo": ws, "commit": commit, "file_count": len(files)}


@mcp.tool()
def create_pr_workspace(base_repo: str, changed_files: dict[str, str], deleted_files: list[str] | None = None) -> dict:
    """Create a sandbox copy of `base_repo` with PR changes applied (used for simulated PRs)."""
    base = _safe(base_repo)
    digest = hashlib.sha256(repr(sorted(changed_files.items())).encode()).hexdigest()[:10]
    ws = f"{base_repo}-pr-{digest}"
    dest = _safe(ws)
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(base, dest)
    for rel, content in changed_files.items():
        target = _repo_file(ws, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for rel in deleted_files or []:
        target = _repo_file(ws, rel)
        if target.is_file():
            target.unlink()
    return {"repo": ws, "changed": sorted(changed_files)}


@mcp.tool()
def list_files(repo: str, pattern: str = "**/*") -> list[str]:
    """List files in a cloned repo matching a glob pattern (relative paths)."""
    base = _safe(repo)
    if not base.is_dir():
        raise ToolError("Unknown repository workspace")
    out = []
    for f in _iter_files(base):
        rel = str(f.relative_to(base)).replace("\\", "/")
        if pattern in ("**/*", "*") or fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, pattern.replace("**/", "")):
            out.append(rel)
    return sorted(out)


@mcp.tool()
def inventory(repo: str) -> dict:
    """File inventory with sizes and line counts; classifies code and dependency files."""
    base = _safe(repo)
    max_bytes = get_settings().max_file_bytes
    files, skipped = [], []
    for f in _iter_files(base):
        rel = str(f.relative_to(base)).replace("\\", "/")
        size = f.stat().st_size
        if f.suffix in CODE_EXT or f.name in DEPENDENCY_FILES:
            if size > max_bytes:
                skipped.append({"path": rel, "reason": f"larger than {max_bytes} bytes"})
                continue
            lines = f.read_text(errors="ignore").count("\n") + 1
            files.append({"path": rel, "size": size, "lines": lines,
                          "kind": "dependency" if f.name in DEPENDENCY_FILES else "code",
                          "language": "python" if f.suffix == ".py" else ("javascript" if f.suffix in CODE_EXT else "manifest")})
        else:
            skipped.append({"path": rel, "reason": "not a supported source file"})
    return {"files": sorted(files, key=lambda x: x["path"]), "skipped": skipped}


@mcp.tool()
def read_file(repo: str, path: str, start: int = 1, end: int = 200, numbered: bool = True) -> str:
    """Read a line range from a file (1-based, inclusive), optionally with line numbers."""
    p = _repo_file(repo, path)
    if not p.is_file():
        raise ToolError(f"File not found: {path}")
    lines = p.read_text(errors="ignore").splitlines()
    start = max(1, start)
    end = min(len(lines), max(start, end))
    chunk = lines[start - 1:end]
    if not numbered:
        return "\n".join(chunk)
    return "\n".join(f"{i}: {line}" for i, line in enumerate(chunk, start))


@mcp.tool()
def file_info(repo: str, path: str) -> dict:
    """Existence check and line count for a file (used by the validators)."""
    try:
        p = _repo_file(repo, path)
    except ToolError:
        return {"exists": False, "lines": 0}
    if not p.is_file():
        return {"exists": False, "lines": 0}
    return {"exists": True, "lines": len(p.read_text(errors="ignore").splitlines())}


@mcp.tool()
def search_code(repo: str, query: str, glob: str = "**/*.py", max_results: int = 50) -> list[dict]:
    """Regex/text search across the repository. Returns path, line and text."""
    base = _safe(repo)
    try:
        rx = re.compile(query)
    except re.error:
        rx = re.compile(re.escape(query))
    hits = []
    for f in _iter_files(base):
        rel = str(f.relative_to(base)).replace("\\", "/")
        if not (fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(rel, glob.replace("**/", ""))):
            continue
        for i, line in enumerate(f.read_text(errors="ignore").splitlines(), 1):
            if rx.search(line):
                hits.append({"path": rel, "line": i, "text": line.strip()[:240]})
                if len(hits) >= max_results:
                    return hits
    return hits


@mcp.tool()
def get_file_hash(repo: str, path: str) -> str:
    """SHA-256 of a file's content (cache key for per-file LLM analysis)."""
    p = _repo_file(repo, path)
    if not p.is_file():
        raise ToolError(f"File not found: {path}")
    return hashlib.sha256(p.read_bytes()).hexdigest()


def workspace_path(repo: str) -> str:
    """Absolute path of a workspace (for co-located analysis tools only)."""
    return str(_safe(repo))


if __name__ == "__main__":
    import uvicorn

    from common.mcp_http import build_http_app

    uvicorn.run(build_http_app(mcp, "repo-mcp"), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")),
                access_log=False)  # JSON access lines with trace ids come from common/logging.py
