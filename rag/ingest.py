"""Phase 4: build the RAG knowledge base.

Splits the documents in rag/data into heading-based chunks (target 500-800 tokens with
~12% overlap for long sections), keeps source and metadata, then:
  * always writes a local index (.data/kb_index.json) used by the offline retriever;
  * when SEARCH_ENDPOINT is set, creates/updates the Azure AI Search index (vector +
    keyword fields, filterable metadata) and uploads chunks embedded with the Azure
    OpenAI embedding deployment, in batches.

Usage: python -m rag.ingest [--azure]"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.config import get_settings  # noqa: E402
from common.logging import get_logger  # noqa: E402

log = get_logger("rag.ingest")
DATA = Path(__file__).resolve().parent / "data"
MAX_CHARS = 3000  # ~750 tokens
OVERLAP = 360  # ~12%
_META_RE = re.compile(r"<!--\s*meta:(.*?)-->")


def _frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        return {}, text
    _, fm, body = text.split("---", 2)
    meta = {}
    for line in fm.strip().splitlines():
        k, _, v = line.partition(":")
        meta[k.strip()] = v.strip()
    return meta, body


def _split_long(text: str) -> list[str]:
    if len(text) <= MAX_CHARS:
        return [text]
    parts, start = [], 0
    while start < len(text):
        end = min(len(text), start + MAX_CHARS)
        cut = text.rfind("\n", start + MAX_CHARS // 2, end)
        end = cut if cut > start and end < len(text) else end
        parts.append(text[start:end])
        if end >= len(text):
            break
        start = end - OVERLAP
    return parts


def build_chunks() -> list[dict]:
    chunks = []
    for path in sorted(DATA.glob("*.md")):
        doc_meta, body = _frontmatter(path.read_text(encoding="utf-8"))
        sections = re.split(r"(?m)^# ", body)
        for sec in sections:
            sec = sec.strip()
            if not sec:
                continue
            title, _, content = sec.partition("\n")
            meta = dict(doc_meta)
            m = _META_RE.search(content)
            if m:
                for pair in m.group(1).split(";"):
                    k, _, v = pair.partition("=")
                    if k.strip():
                        meta[k.strip()] = v.strip()
                content = _META_RE.sub("", content).strip()
            for i, piece in enumerate(_split_long(content)):
                cid = hashlib.sha256(f"{path.name}|{title}|{i}".encode()).hexdigest()[:16]
                chunks.append({
                    "id": cid,
                    "title": title.strip(),
                    "content": f"{title.strip()}\n{piece.strip()}",
                    "source": doc_meta.get("source", path.stem),
                    "url": doc_meta.get("url", ""),
                    "topic": meta.get("topic", doc_meta.get("topic", "")),
                    "language": meta.get("language", doc_meta.get("language", "any")),
                    "cwe_id": meta.get("cwe_id", ""),
                    "owasp_id": meta.get("owasp_id", ""),
                    "rule_id": meta.get("rule_id", ""),
                    "mandatory": meta.get("mandatory", "false") == "true",
                })
    return chunks


def write_local(chunks: list[dict]) -> Path:
    out = get_settings().data_dir / "kb_index.json"
    out.write_text(json.dumps(chunks, indent=1), encoding="utf-8")
    return out


def push_to_azure(chunks: list[dict], dimensions: int = 1536) -> None:
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    from common.azure import embed, search_credential

    s = get_settings()
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dimensions, vector_search_profile_name="hnsw-profile"),
        SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="url", type=SearchFieldDataType.String),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True, facetable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
    ]
    index = SearchIndex(
        name=s.search_index, fields=fields,
        vector_search=VectorSearch(algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
                                   profiles=[VectorSearchProfile(name="hnsw-profile", algorithm_configuration_name="hnsw")]),
    )
    SearchIndexClient(s.search_endpoint, search_credential()).create_or_update_index(index)
    client = SearchClient(s.search_endpoint, s.search_index, search_credential())
    for i in range(0, len(chunks), 16):
        batch = chunks[i:i + 16]
        vectors = embed([c["content"] for c in batch])
        docs = [{**c, "content_vector": v} for c, v in zip(batch, vectors, strict=True)]
        client.upload_documents(docs)
        log.info(f"uploaded {i + len(batch)}/{len(chunks)} chunks to {s.search_index}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--azure", action="store_true", help="also push to Azure AI Search (needs SEARCH_ENDPOINT)")
    ap.add_argument("--dimensions", type=int, default=1536)
    args = ap.parse_args()
    chunks = build_chunks()
    path = write_local(chunks)
    print(f"{len(chunks)} chunks written to {path}")
    if args.azure or get_settings().search_endpoint:
        push_to_azure(chunks, args.dimensions)
        print(f"Azure AI Search index '{get_settings().search_index}' updated")


if __name__ == "__main__":
    main()
