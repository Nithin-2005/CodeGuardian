"""Long-term and semantic memory (section 4.5, Phase 7).

* findings history: every validated finding is stored per repository by fingerprint
  (rule id + file path + normalised snippet hash) with first/last seen and status;
* feedback: developer decisions (false_positive / accepted_risk / fixed) consulted by
  the Code Validation Agent before reporting;
* new / existing / fixed tagging relative to the previous scan;
* semantic memory: confirmed findings and fixes, searchable by similarity (Azure AI
  Search memory index when configured, local BM25 otherwise)."""
from __future__ import annotations

from typing import Any

from .models import Feedback, Finding, now_iso
from .store import get_store


def repo_key(repo: str) -> str:
    return repo.rstrip("/").removesuffix(".git").lower()


# ---------------------------------------------------------------- feedback
def add_feedback(fb: Feedback) -> dict:
    doc = {"id": fb.fingerprint, "pk": repo_key(fb.repo), **fb.model_dump()}
    return get_store().upsert("feedback", doc)


def remove_feedback(repo: str, fingerprint: str) -> None:
    get_store().delete("feedback", fingerprint, repo_key(repo))


def get_feedback(repo: str) -> dict[str, dict]:
    return {d["fingerprint"]: d for d in get_store().query("feedback", repo_key(repo))}


# ---------------------------------------------------------------- findings history
def previous_findings(repo: str) -> dict[str, dict]:
    return {d["id"]: d for d in get_store().query("findings", repo_key(repo), limit=5000)}


def tag_and_diff(repo: str, findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Tag findings new/existing and return (tagged findings, fixed since last scan)."""
    prev = previous_findings(repo)
    current = set()
    for f in findings:
        fp = f.get("fingerprint") or Finding(**f).compute_fingerprint()
        f["fingerprint"] = fp
        current.add(fp)
        p = prev.get(fp)
        f["status"] = "existing" if p and p.get("state") == "open" else "new"
        if p:
            f["first_seen"] = p.get("first_seen")
    fixed = [p for fp, p in prev.items() if p.get("state") == "open" and fp not in current]
    return findings, fixed


def save_scan_findings(repo: str, scan_id: str, findings: list[dict], fixed: list[dict], full_scan: bool) -> None:
    store = get_store()
    ts = now_iso()
    pk = repo_key(repo)
    for f in findings:
        store.upsert("findings", {"id": f["fingerprint"], "pk": pk, "state": "open", "last_seen": ts,
                                  "first_seen": f.get("first_seen") or ts, "last_scan": scan_id,
                                  "title": f["title"], "file_path": f["file_path"], "start_line": f["start_line"],
                                  "severity": f["severity"], "category": f["category"], "cwe": f.get("cwe"),
                                  "rule_id": f.get("rule_id"), "evidence": f.get("evidence", "")[:500],
                                  "suggested_fix": f.get("suggested_fix", "")})
    if full_scan:  # a PR scan only sees a subset of files, so it cannot declare findings fixed
        for p in fixed:
            store.upsert("findings", {**p, "state": "fixed", "fixed_in_scan": scan_id, "fixed_at": ts})


# ---------------------------------------------------------------- semantic memory
def similar_past_findings(repo: str, finding: dict, k: int = 2) -> list[dict]:
    """Similarity lookup over confirmed findings (title, CWE, snippet)."""
    from rag.retrieve import _BM25  # local lexical similarity; Azure AI Search memory index in cloud

    docs = [{"content": f"{d.get('title')} {d.get('cwe') or ''} {d.get('evidence', '')}", **d}
            for d in previous_findings(repo).values() if d.get("id") != finding.get("fingerprint")]
    if not docs:
        return []
    hits = _BM25(docs).search(f"{finding.get('title')} {finding.get('cwe') or ''} {finding.get('evidence', '')}", k, None, None)
    return [h for score, h in hits if score > 3.0]


def memory_stats(repo: str | None = None) -> dict[str, Any]:
    store = get_store()
    findings = store.query("findings", repo_key(repo) if repo else None, limit=10000)
    feedback = store.query("feedback", repo_key(repo) if repo else None, limit=10000)
    return {"open": sum(1 for f in findings if f.get("state") == "open"),
            "fixed": sum(1 for f in findings if f.get("state") == "fixed"),
            "feedback": len(feedback)}
