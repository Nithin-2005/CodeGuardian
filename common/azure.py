"""Azure client factories. Every client authenticates with Microsoft Entra ID
(managed identity in Azure, developer login locally); no keys are needed in code.
An API key is accepted for Azure OpenAI only as a local-development fallback."""
from __future__ import annotations

from functools import lru_cache

from .config import get_settings


@lru_cache(maxsize=1)
def credential():
    from azure.identity import DefaultAzureCredential

    s = get_settings()
    return DefaultAzureCredential(managed_identity_client_id=s.managed_identity_client_id or None,
                                  exclude_interactive_browser_credential=True)


def search_credential():
    """Azure AI Search: an API key for local development (SEARCH_KEY), otherwise Entra ID."""
    s = get_settings()
    if s.search_key:
        from azure.core.credentials import AzureKeyCredential

        return AzureKeyCredential(s.search_key)
    return credential()


def aoai_token_provider():
    from azure.identity import get_bearer_token_provider

    return get_bearer_token_provider(credential(), "https://cognitiveservices.azure.com/.default")


@lru_cache(maxsize=1)
def openai_client():
    from openai import AzureOpenAI

    s = get_settings()
    if s.aoai_api_key:
        return AzureOpenAI(azure_endpoint=s.aoai_endpoint, api_key=s.aoai_api_key, api_version=s.aoai_api_version)
    return AzureOpenAI(azure_endpoint=s.aoai_endpoint, azure_ad_token_provider=aoai_token_provider(),
                       api_version=s.aoai_api_version)


def embed(texts: list[str]) -> list[list[float]]:
    from . import telemetry

    s = get_settings()
    resp = openai_client().embeddings.create(model=s.embed_deployment, input=texts)
    telemetry.record(tokens=getattr(resp.usage, "total_tokens", 0), embedding_calls=1)
    return [d.embedding for d in resp.data]


def keyvault_secret(name: str) -> str | None:
    s = get_settings()
    if not s.keyvault_url:
        return None
    from azure.keyvault.secrets import SecretClient

    return SecretClient(vault_url=s.keyvault_url, credential=credential()).get_secret(name).value
