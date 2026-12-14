"""A2A service wrapper for the Report Generator Agent."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.a2a import build_app, make_card  # noqa: E402
from services.report_agent.agent import build_report  # noqa: E402

CARD = make_card(
    "report-agent",
    "Groups, de-duplicates and explains validated findings and builds the review-ready report draft (HTML, PDF and JSON).",
    [{"id": "build_report", "name": "Build report",
      "description": "Build or rebuild (with validator defects) the report draft from validated findings.",
      "tags": ["report"], "inputModes": ["application/json"], "outputModes": ["application/json"]}],
)
SKILLS = {"build_report": build_report}
app = build_app(CARD, SKILLS)
