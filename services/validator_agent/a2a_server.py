"""A2A service wrapper for the Code Validation Agent."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.a2a import build_app, make_card  # noqa: E402
from services.validator_agent.agent import validate_findings  # noqa: E402

CARD = make_card(
    "validator-agent",
    "Confirms or rejects candidate findings by reading surrounding code, checks evidence, applies developer feedback memory and assigns final severity and confidence.",
    [{"id": "validate_findings", "name": "Validate findings",
      "description": "Validate candidate findings against the repository; returns validated, rejected and suppressed lists.",
      "tags": ["validation", "false-positive-reduction"], "inputModes": ["application/json"], "outputModes": ["application/json"]}],
)
SKILLS = {"validate_findings": validate_findings}
app = build_app(CARD, SKILLS)
