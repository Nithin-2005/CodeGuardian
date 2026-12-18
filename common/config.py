"""Configuration loader (Appendix B). Values come from the environment; a local
`.env` file is read for development only and must never be committed."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env_file = Path(os.environ.get("CODEGUARDIAN_ENV_FILE", ROOT / ".env"))
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


def _get(key: str, default: str = "") -> str:
    value = os.environ.get(key, default).strip()
    return default if value == "not-configured" else value  # placeholder Key Vault secrets


class Settings:
    """Typed view over the environment. Read once; call `get_settings.cache_clear()` in tests."""

    def __init__(self) -> None:
        # Azure OpenAI
        self.aoai_endpoint = _get("AOAI_ENDPOINT")
        self.aoai_api_version = _get("AOAI_API_VERSION", "2024-10-21")
        self.aoai_api_key = _get("AOAI_API_KEY")  # dev only; prefer managed identity
        self.chat_deployment = _get("CHAT_DEPLOYMENT", "chat")
        self.embed_deployment = _get("EMBED_DEPLOYMENT", "embed")
        # Azure AI Search
        self.search_endpoint = _get("SEARCH_ENDPOINT")
        self.search_index = _get("SEARCH_INDEX", "codeguardian-kb")
        self.search_memory_index = _get("SEARCH_MEMORY_INDEX", "codeguardian-memory")
        self.search_key = _get("SEARCH_KEY")  # local-dev fallback; Entra ID is used when empty
        # Cosmos DB
        self.cosmos_endpoint = _get("COSMOS_ENDPOINT")
        self.cosmos_db = _get("COSMOS_DB", "codeguardian")
        self.cosmos_key = _get("COSMOS_KEY")  # local-dev fallback; Entra ID is used when empty
        # Storage
        self.blob_account_url = _get("BLOB_ACCOUNT_URL")
        self.report_container = _get("REPORT_CONTAINER", "reports")
        self.blob_account_key = _get("BLOB_ACCOUNT_KEY")  # local-dev fallback; Entra ID is used when empty
        self.keyvault_url = _get("KEYVAULT_URL")
        self.managed_identity_client_id = _get("AZURE_CLIENT_ID")
        # GitHub
        self.webhook_secret = _get("WEBHOOK_SECRET")
        self.github_app_id = _get("GITHUB_APP_ID")
        self.github_private_key = _get("GITHUB_PRIVATE_KEY")
        self.github_token = _get("GITHUB_TOKEN")  # write-scoped token for checks/reviews
        self.github_read_token = _get("GITHUB_READ_TOKEN")  # read-only token for cloning
        self.github_repo = _get("GITHUB_REPO")  # owner/name where the UI opens real pull requests
        self.public_base_url = _get("PUBLIC_BASE_URL", "http://localhost:8000")
        # browser-facing observability UIs (set in docker compose; empty hides the links)
        self.jaeger_ui_url = _get("JAEGER_UI_URL").rstrip("/")
        self.kibana_url = _get("KIBANA_URL").rstrip("/")
        self.grafana_url = _get("GRAFANA_URL").rstrip("/")
        self.prometheus_url = _get("PROMETHEUS_URL").rstrip("/")
        self.override_users = [u.strip() for u in _get("OVERRIDE_USERS", "admin").split(",") if u.strip()]
        # MCP servers (empty => in-process MCP over memory transport)
        self.repo_mcp_url = _get("REPO_MCP_URL")
        self.analysis_mcp_url = _get("ANALYSIS_MCP_URL")
        self.github_mcp_url = _get("GITHUB_MCP_URL")
        # A2A agents (empty => in-process A2A dispatch)
        self.scanner_a2a_url = _get("SCANNER_A2A_URL")
        self.validator_a2a_url = _get("VALIDATOR_A2A_URL")
        self.report_a2a_url = _get("REPORT_A2A_URL")
        self.report_validator_a2a_url = _get("REPORT_VALIDATOR_A2A_URL")
        self.prgate_a2a_url = _get("PRGATE_A2A_URL")
        self.a2a_token = _get("A2A_INTERNAL_TOKEN")  # signed internal token shared via Key Vault
        self.a2a_timeout = float(_get("A2A_TIMEOUT_SECONDS", "600"))
        # Foundry
        self.foundry_project_endpoint = _get("FOUNDRY_PROJECT_ENDPOINT")
        self.foundry_agent_id = _get("FOUNDRY_AGENT_ID")
        # Key for *calling* an existing agent (local dev); creating agents always needs Entra ID.
        self.foundry_api_key = _get("FOUNDRY_API_KEY")
        # Limits
        self.max_files = int(_get("MAX_FILES", "400"))
        self.max_llm_files = int(_get("MAX_LLM_FILES", "8"))
        self.max_tokens_per_file = int(_get("MAX_TOKENS_PER_FILE", "6000"))
        self.max_tool_calls = int(_get("MAX_TOOL_CALLS", "60"))
        self.scan_timeout_seconds = int(_get("SCAN_TIMEOUT_SECONDS", "900"))
        self.token_budget_per_scan = int(_get("TOKEN_BUDGET_PER_SCAN", "200000"))
        self.max_file_bytes = int(_get("MAX_FILE_BYTES", "300000"))
        self.report_retry_limit = int(_get("REPORT_RETRY_LIMIT", "2"))
        self.rag_top_k = int(_get("RAG_TOP_K", "5"))
        self.use_rag = _get("USE_RAG", "true").lower() != "false"
        self.prompt_version = _get("PROMPT_VERSION", "v2")
        # Local paths
        self.data_dir = Path(_get("DATA_DIR", str(ROOT / ".data"))).resolve()
        self.work_dir = Path(_get("WORK_DIR", str(self.data_dir / "work"))).resolve()
        self.appinsights = _get("APPLICATIONINSIGHTS_CONNECTION_STRING")
        for d in (self.data_dir, self.work_dir):
            try:
                d.mkdir(parents=True, exist_ok=True)
            except OSError:  # e.g. a service image without a workspace volume
                pass

    @property
    def llm_enabled(self) -> bool:
        return bool(self.aoai_endpoint)

    def mode_summary(self) -> dict[str, str]:
        return {
            "llm": f"Azure OpenAI ({self.chat_deployment})" if self.aoai_endpoint else "Offline reasoner (no AOAI_ENDPOINT)",
            "rag": "Azure AI Search (hybrid)" if self.search_endpoint else "Local BM25 index",
            "memory": "Azure Cosmos DB" if self.cosmos_endpoint else "Local SQLite",
            "reports": "Azure Blob Storage" if self.blob_account_url else "Local disk",
            "mcp": "Streamable HTTP" if self.repo_mcp_url else "In-process (memory transport)",
            "a2a": "HTTP JSON-RPC" if self.scanner_a2a_url else "In-process dispatch",
            "report_validator": "Foundry Agent Service" if self.foundry_project_endpoint else "Local agent",
            "github": "GitHub API" if (self.github_token or self.github_app_id) else "Simulated (no credentials)",
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
