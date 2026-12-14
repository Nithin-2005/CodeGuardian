"""LangChain tool wrapping retrieval (Phase 4, step 6)."""
from __future__ import annotations

from langchain_core.tools import tool

from .retrieve import citation, retrieve


@tool("security_knowledge_search")
def security_knowledge_search(query: str, language: str = "python", cwe_id: str = "") -> str:
    """Search the secure-coding knowledge base (OWASP Top 10, CWE, language guides,
    organisation standards, remediation patterns). Returns passages with citations."""
    hits = retrieve(query, language=language or None, cwe_id=cwe_id or None)
    if not hits:
        return "No relevant guidance found."
    return "\n\n".join(f"[{i}] {citation(h)}\n{h['content']}" for i, h in enumerate(hits, 1))
