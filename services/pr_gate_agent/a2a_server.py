"""A2A service wrapper for the PR Gate Agent."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.a2a import build_app, make_card  # noqa: E402
from services.pr_gate_agent.agent import decide_pr, publish_result  # noqa: E402

CARD = make_card(
    "pr-gate-agent",
    "Applies the deterministic PR gate policy to validated findings and posts the check run and review to GitHub.",
    [
        {"id": "decide_pr", "name": "Decide PR", "description": "BLOCK / APPROVE / APPROVE_WITH_WARNINGS with reasons (fail closed).",
         "tags": ["gate", "policy"], "inputModes": ["application/json"], "outputModes": ["application/json"]},
        {"id": "publish_result", "name": "Publish result", "description": "Update the check run and submit the PR review via github-mcp.",
         "tags": ["github"], "inputModes": ["application/json"], "outputModes": ["application/json"]},
    ],
)
SKILLS = {"decide_pr": decide_pr, "publish_result": publish_result}
app = build_app(CARD, SKILLS)
