"""Run records and live progress (persisted in the `runs` container)."""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any

from common.models import now_iso
from common.store import get_store

_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
_cache: dict[str, dict] = {}


def _load(scan_id: str) -> dict:
    if scan_id not in _cache:
        _cache[scan_id] = get_store().get("runs", scan_id, "run") or {"id": scan_id, "pk": "run", "steps": []}
    return _cache[scan_id]


def _save(doc: dict) -> None:
    doc["updated_at"] = now_iso()
    get_store().upsert("runs", doc)


def create(scan_id: str, **fields: Any) -> dict:
    with _locks[scan_id]:
        doc = {"id": scan_id, "pk": "run", "status": "queued", "created_at": now_iso(), "steps": [], **fields}
        _cache[scan_id] = doc
        _save(doc)
        return doc


def update(scan_id: str, **fields: Any) -> None:
    if scan_id in ("-", None):
        return
    with _locks[scan_id]:
        doc = _load(scan_id)
        doc.update(fields)
        _save(doc)


def step_start(scan_id: str, name: str, detail: str | None = None) -> None:
    if scan_id in ("-", None):
        return
    with _locks[scan_id]:
        doc = _load(scan_id)
        if doc.get("status") in ("queued", "awaiting_review"):
            doc["status"] = "running"
        doc["current_step"] = name
        doc["steps"].append({"node": name, "status": "running", "started": time.time(), "detail": detail})
        _save(doc)


def step_end(scan_id: str, name: str, status: str, detail: str | None = None) -> None:
    if scan_id in ("-", None):
        return
    with _locks[scan_id]:
        doc = _load(scan_id)
        for st in reversed(doc["steps"]):
            if st["node"] == name and st["status"] == "running":
                st["status"] = status
                st["ended"] = time.time()
                st["duration_ms"] = round((st["ended"] - st["started"]) * 1000)
                if detail:
                    st["detail"] = detail
                break
        _save(doc)


def get(scan_id: str) -> dict | None:
    with _locks[scan_id]:
        if scan_id in _cache:
            return dict(_cache[scan_id])
    return get_store().get("runs", scan_id, "run")


def list_runs(limit: int = 200) -> list[dict]:
    runs = get_store().query("runs", "run", limit=limit)
    return sorted(runs, key=lambda r: r.get("created_at", ""), reverse=True)


def forget(scan_id: str) -> None:
    _cache.pop(scan_id, None)
