"""Phase 4: retrieval. `retrieve(query, language, k)` performs hybrid search
(keyword + vector) on Azure AI Search when configured, otherwise BM25 over the local
index built by rag.ingest. Results always carry their source for citation."""
from __future__ import annotations

import json
import math
import re
import sys
import threading
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.config import get_settings  # noqa: E402

_TOKEN = re.compile(r"[a-z0-9]+(?:-[0-9]+)?")
_STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "is", "for", "be", "with", "on", "by", "how", "should",
         "what", "are", "it", "as", "that", "this", "use", "do", "i", "can", "my", "when", "from"}
_lock = threading.Lock()
_local: "_BM25 | None" = None


def _stem(t: str) -> str:
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    if len(t) > 3 and t.endswith("s") and not t.endswith("ss"):
        return t[:-1]
    return t


def _tokens(text: str) -> list[str]:
    return [_stem(t) for t in _TOKEN.findall(text.lower()) if t not in _STOP]


class _BM25:
    def __init__(self, docs: list[dict], k1: float = 1.4, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.tf = [Counter(_tokens(d["content"] + " " + d.get("cwe_id", "") + " " + d.get("owasp_id", ""))) for d in docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df: Counter = Counter()
        for t in self.tf:
            df.update(t.keys())
        n = len(docs)
        self.idf = {term: math.log(1 + (n - f + 0.5) / (f + 0.5)) for term, f in df.items()}

    def search(self, query: str, k: int, language: str | None, cwe_id: str | None) -> list[tuple[float, dict]]:
        q = _tokens(query)
        scored = []
        for i, doc in enumerate(self.docs):
            if language and doc.get("language") not in (language, "any"):
                continue
            score = 0.0
            for term in q:
                f = self.tf[i].get(term, 0)
                if f:
                    score += self.idf.get(term, 0) * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg))
            if cwe_id and doc.get("cwe_id") == cwe_id:
                score += 6.0
            if score > 0:
                scored.append((score, doc))
        scored.sort(key=lambda x: -x[0])
        return scored[:k]


def _load_local() -> _BM25:
    global _local
    with _lock:
        if _local is None:
            path = get_settings().data_dir / "kb_index.json"
            if not path.exists():
                from rag.ingest import build_chunks, write_local

                write_local(build_chunks())
            _local = _BM25(json.loads(path.read_text(encoding="utf-8")))
        return _local


def reset_local_index() -> None:
    global _local
    with _lock:
        _local = None


def _azure_search(query: str, k: int, language: str | None, cwe_id: str | None) -> list[dict]:
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    from common.azure import embed, search_credential

    s = get_settings()
    client = SearchClient(s.search_endpoint, s.search_index, search_credential())
    filters = []
    if language:
        filters.append(f"(language eq '{language}' or language eq 'any')")
    vector = VectorizedQuery(vector=embed([query])[0], k_nearest_neighbors=max(k, 10), fields="content_vector")
    text = f"{query} {cwe_id}" if cwe_id else query
    results = client.search(search_text=text, vector_queries=[vector], filter=" and ".join(filters) or None, top=k,
                            select=["id", "title", "content", "source", "url", "topic", "language", "cwe_id", "owasp_id",
                                    "rule_id", "mandatory"])
    return [{**{key: r.get(key) for key in r if not key.startswith("@")}, "score": round(r["@search.score"], 4)}
            for r in results]


def retrieve(query: str, language: str | None = "python", k: int | None = None, cwe_id: str | None = None) -> list[dict]:
    """Hybrid retrieval with source metadata. `language` filters to that language or 'any'."""
    s = get_settings()
    k = k or s.rag_top_k
    if s.search_endpoint:
        try:
            return _azure_search(query, k, language, cwe_id)
        except Exception as exc:  # noqa: BLE001 - degrade to local index, but say so
            from common.logging import get_logger

            get_logger("rag").warning(f"Azure AI Search unavailable, using local index: {exc}")
    hits = _load_local().search(query, k, language, cwe_id)
    return [{**{key: doc.get(key) for key in ("id", "title", "content", "source", "url", "topic", "language", "cwe_id",
                                              "owasp_id", "rule_id", "mandatory")}, "score": round(score, 3)}
            for score, doc in hits]


def format_context(passages: list[dict], max_chars: int = 3500) -> str:
    out, used = [], 0
    for i, p in enumerate(passages, 1):
        block = f"[{i}] ({p['source']} - {p['title']})\n{p['content']}\n"
        if used + len(block) > max_chars:
            break
        out.append(block)
        used += len(block)
    return "\n".join(out)


def citation(p: dict) -> str:
    ref = p.get("cwe_id") or p.get("owasp_id") or p.get("rule_id") or ""
    return f"{p['source']}: {p['title']}" + (f" ({ref})" if ref and ref not in p["title"] else "")
