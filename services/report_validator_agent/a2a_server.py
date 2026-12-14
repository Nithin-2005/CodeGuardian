"""A2A service wrapper for the Report Validation Agent."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.a2a import build_app, make_card  # noqa: E402
from services.report_validator_agent.agent import validate_report  # noqa: E402

CARD = make_card(
    "report-validator-agent",
    "Independently checks a report draft: evidence present, paths and lines exist, severities consistent, summary matches details, no hallucinated references.",
    [{"id": "validate_report", "name": "Validate report",
      "description": "Returns approved or a list of defects for the Report Generator to correct.",
      "tags": ["validation", "report"], "inputModes": ["application/json"], "outputModes": ["application/json"]}],
)
SKILLS = {"validate_report": validate_report}
app = build_app(CARD, SKILLS)
