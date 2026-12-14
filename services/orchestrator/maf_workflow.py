"""Phase 11B: the same pipeline on Microsoft Agent Framework (MAF) workflows, for
comparison with the LangGraph orchestrator.

* sequential:  prepare -> Scanner -> Validator -> PR Gate
* concurrent:  prepare -> fan-out {security scan, quality scan} -> fan-in merge -> Validator -> PR Gate

Executors call the same agents (A2A) and MCP tools as the LangGraph graph, so results
are directly comparable. The gate decision is deterministic code in both tracks.

Usage: python -m services.orchestrator.maf_workflow [--concurrent] [--pr evaluation/prs/pr01_sql_injection.json]
Written against agent-framework 1.27 (record the version you install)."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_framework import WorkflowBuilder, WorkflowContext, executor  # noqa: E402

from common import a2a, mcp_client  # noqa: E402

SECURITY_RULES = {"bandit", "semgrep", "secret-scan", "gitleaks", "pip-audit", "dependency-audit"}


def _scan_id() -> str:
    return f"maf-{time.strftime('%H%M%S')}"


@executor(id="prepare")
async def prepare(request: dict, ctx: WorkflowContext[dict]) -> None:
    def work():
        base = mcp_client.call("repo", "clone_repo", {"source": request.get("repo", "demo")}, caller="maf")
        ws, files = base["repo"], None
        if request.get("pr_files"):
            ws = mcp_client.call("repo", "create_pr_workspace", {"base_repo": base["repo"], "changed_files": request["pr_files"]},
                                 caller="maf")["repo"]
            files = sorted(request["pr_files"])
        return ws, files

    ws, files = await asyncio.to_thread(work)
    await ctx.send_message({**request, "workspace": ws, "files": files, "scan_id": request.get("scan_id") or _scan_id()})


@executor(id="scanner")
async def scanner(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await asyncio.to_thread(a2a.send, "scanner-agent", "scan_files", {"repo": state["workspace"], "files": state["files"]},
                                  state["scan_id"])
    await ctx.send_message({**state, "candidates": res["findings"]})


@executor(id="security_scan")
async def security_scan(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await asyncio.to_thread(a2a.send, "scanner-agent", "scan_files", {"repo": state["workspace"], "files": state["files"]},
                                  state["scan_id"])
    await ctx.send_message({**state, "candidates": [f for f in res["findings"] if (f.get("tool") or "") in SECURITY_RULES]})


@executor(id="quality_scan")
async def quality_scan(state: dict, ctx: WorkflowContext[dict]) -> None:
    def work():
        out = []
        for tool in ("run_linter", "run_code_rules"):
            out += mcp_client.call("analysis", tool, {"repo": state["workspace"], "files": state["files"]}, caller="maf")["findings"]
        return out

    await ctx.send_message({**state, "candidates": await asyncio.to_thread(work)})


@executor(id="merge")
async def merge(results: list[dict], ctx: WorkflowContext[dict]) -> None:
    base = dict(results[0])
    base["candidates"] = [f for r in results for f in r["candidates"]]
    await ctx.send_message(base)


@executor(id="validator")
async def validator(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await asyncio.to_thread(a2a.send, "validator-agent", "validate_findings",
                                  {"repo": state["workspace"], "repo_key": "maf-track", "findings": state["candidates"]},
                                  state["scan_id"])
    await ctx.send_message({**state, "validated": res["validated"], "rejected": len(res["rejected"])})


@executor(id="pr_gate")
async def pr_gate(state: dict, ctx: WorkflowContext[Any, dict]) -> None:
    decision = await asyncio.to_thread(a2a.send, "pr-gate-agent", "decide_pr", {"findings": state["validated"]}, state["scan_id"])
    await ctx.yield_output({"scan_id": state["scan_id"], "candidates": len(state["candidates"]), "validated": len(state["validated"]),
                            "rejected": state["rejected"], "decision": decision["decision"], "reason": decision["reason"]})


def build(concurrent: bool = False):
    if not concurrent:
        return (WorkflowBuilder(name="codeguardian-sequential", start_executor=prepare)
                .add_chain([prepare, scanner, validator, pr_gate]).build())
    return (WorkflowBuilder(name="codeguardian-concurrent", start_executor=prepare)
            .add_fan_out_edges(prepare, [security_scan, quality_scan])
            .add_fan_in_edges([security_scan, quality_scan], merge)
            .add_chain([merge, validator, pr_gate]).build())


async def run(request: dict, concurrent: bool = False) -> dict:
    wf = build(concurrent)
    t0 = time.perf_counter()
    result = await wf.run(request)
    outputs = result.get_outputs()
    return {**(outputs[-1] if outputs else {}), "mode": "concurrent" if concurrent else "sequential",
            "duration_s": round(time.perf_counter() - t0, 2)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--concurrent", action="store_true")
    ap.add_argument("--pr", help="PR scenario JSON (scans only its changed files)")
    args = ap.parse_args()
    request: dict = {"repo": "demo"}
    if args.pr:
        request["pr_files"] = json.loads(Path(args.pr).read_text(encoding="utf-8"))["files"]
    print(json.dumps(asyncio.run(run(request, args.concurrent)), indent=2))


if __name__ == "__main__":
    main()
