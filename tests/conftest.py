import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Isolated data directory and offline mode for every test run (set before any import of settings).
_tmp = tempfile.mkdtemp(prefix="codeguardian-test-")
os.environ["DATA_DIR"] = _tmp
os.environ["CODEGUARDIAN_ENV_FILE"] = str(Path(_tmp) / "none.env")
os.environ["WEBHOOK_SECRET"] = "test-secret"
os.environ["DEPENDENCY_AUDIT_ONLINE"] = "false"
for key in ("AOAI_ENDPOINT", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "GITHUB_TOKEN", "GITHUB_APP_ID",
            "FOUNDRY_PROJECT_ENDPOINT", "REPO_MCP_URL", "ANALYSIS_MCP_URL", "GITHUB_MCP_URL", "SCANNER_A2A_URL",
            "VALIDATOR_A2A_URL", "REPORT_A2A_URL", "REPORT_VALIDATOR_A2A_URL", "PRGATE_A2A_URL", "A2A_INTERNAL_TOKEN",
            "CODEGUARDIAN_API_KEY"):
    os.environ.pop(key, None)

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def demo_workspace() -> str:
    from common import mcp_client

    return mcp_client.call("repo", "clone_repo", {"source": "demo"})["repo"]


@pytest.fixture(scope="session")
def demo_scan():
    """One full scan of the seeded repo through the whole graph (shared by several tests)."""
    from services.orchestrator import graph, progress, runner

    sid = runner.start_scan("demo", wait=True)
    state = graph.get_app().get_state({"configurable": {"thread_id": sid}}).values
    return {"scan_id": sid, "run": progress.get(sid), "state": state}
