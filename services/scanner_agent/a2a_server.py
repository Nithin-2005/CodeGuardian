"""A2A service wrapper for the Repo Scanner Agent."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.a2a import build_app, make_card  # noqa: E402
from services.scanner_agent.agent import scan_diff, scan_files  # noqa: E402

CARD = make_card(
    "scanner-agent",
    "Finds vulnerabilities, bugs, code smells and errors by combining static analysis (via MCP) with LLM reasoning grounded in RAG.",
    [
        {"id": "scan_files", "name": "Scan files", "description": "Scan a repository workspace (optionally a file subset).",
         "tags": ["sast", "security", "quality"], "inputModes": ["application/json"], "outputModes": ["application/json"]},
        {"id": "scan_diff", "name": "Scan PR diff", "description": "Scan the files changed by a pull request.",
         "tags": ["pr", "sast"], "inputModes": ["application/json"], "outputModes": ["application/json"]},
    ],
)
SKILLS = {"scan_files": scan_files, "scan_diff": scan_diff}
app = build_app(CARD, SKILLS)
