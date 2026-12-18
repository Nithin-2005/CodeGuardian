"""analysis-mcp: static analysers exposed as MCP tools, each returning normalised
Finding JSON (no LLM involvement). Tools: run_semgrep, run_bandit, run_dependency_audit,
run_secret_scan, run_linter, run_code_rules, run_all.

The workspace directory is shared with repo-mcp (a mounted volume in containers).
Scanned code is analysed, never executed."""
from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from common.config import get_settings  # noqa: E402
from mcp_servers.analysis_mcp.normalisers import tools as T  # noqa: E402
from mcp_servers.analysis_mcp.normalisers.code_rules import run_code_rules as _code_rules  # noqa: E402

mcp = MCPServer("analysis-mcp", instructions="Deterministic static analysis returning Finding JSON.")


def _base(repo: str) -> Path:
    root = get_settings().work_dir.resolve()
    p = (root / repo).resolve()
    if root not in p.parents or not p.is_dir():
        raise ToolError("Unknown repository workspace")
    return p


def _clean(files: list[str] | None, base: Path) -> list[str] | None:
    if files is None:
        return None
    out = []
    for f in files:
        p = (base / f).resolve()
        if base in p.parents:
            out.append(str(p.relative_to(base)).replace("\\", "/"))
    return out


def _wrap(fn, repo: str, files: list[str] | None) -> dict:
    base = _base(repo)
    findings, status = fn(base, _clean(files, base))
    return {"findings": findings, "status": status}


@mcp.tool()
def run_bandit(repo: str, files: list[str] | None = None) -> dict:
    """Run Bandit (Python security linter) and return normalised findings."""
    return _wrap(T.run_bandit, repo, files)


@mcp.tool()
def run_semgrep(repo: str, files: list[str] | None = None) -> dict:
    """Run Semgrep with the CodeGuardian rule pack (Python + JavaScript)."""
    return _wrap(T.run_semgrep, repo, files)


@mcp.tool()
def run_linter(repo: str, files: list[str] | None = None) -> dict:
    """Run Ruff for bugs and code smells (unused code, complexity, bare except...)."""
    return _wrap(T.run_linter, repo, files)


@mcp.tool()
def run_secret_scan(repo: str, files: list[str] | None = None) -> dict:
    """Run Gitleaks (or the built-in secret patterns) to find committed credentials."""
    return _wrap(T.run_secret_scan, repo, files)


@mcp.tool()
def run_dependency_audit(repo: str, files: list[str] | None = None) -> dict:
    """Audit pinned dependencies with pip-audit (falls back to an offline advisory snapshot)."""
    return _wrap(T.run_dependency_audit, repo, files)


@mcp.tool()
def run_code_rules(repo: str, files: list[str] | None = None) -> dict:
    """Run CodeGuardian AST rules: off-by-one, None dereference, resource leaks, smells."""
    return _wrap(_code_rules, repo, files)


TOOLS = {
    "bandit": T.run_bandit, "semgrep": T.run_semgrep, "ruff": T.run_linter, "secrets": T.run_secret_scan,
    "dependencies": T.run_dependency_audit, "code_rules": _code_rules,
}


@mcp.tool()
def run_all(repo: str, files: list[str] | None = None) -> dict:
    """Run every analyser concurrently; returns findings plus a per-tool status list."""
    base = _base(repo)
    clean = _clean(files, base)
    findings: list[dict] = []
    statuses: list[dict] = []
    with ThreadPoolExecutor(max_workers=len(TOOLS)) as pool:
        futures = {name: pool.submit(fn, base, clean) for name, fn in TOOLS.items()}
        for name, fut in futures.items():
            try:
                f, s = fut.result()
            except Exception as exc:  # noqa: BLE001 - one tool failing must not hide the others
                f, s = [], {"tool": name, "status": "failed", "reason": str(exc)[:200]}
            findings += f
            statuses.append(s)
    return {"findings": findings, "status": statuses}


if __name__ == "__main__":
    import uvicorn

    from common.mcp_http import build_http_app

    uvicorn.run(build_http_app(mcp, "analysis-mcp"), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")),
                access_log=False)  # JSON access lines with trace ids come from common/logging.py
