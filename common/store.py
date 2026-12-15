"""Document store for long-term memory and run records (Phase 7).

Containers: runs, findings (pk = repository), feedback (pk = repository), overrides,
deliveries (webhook de-duplication). Backed by Azure Cosmos DB (NoSQL API, Entra ID
auth) when COSMOS_ENDPOINT is set, otherwise by a local SQLite file with the same
document semantics."""
from __future__ import annotations

import json
import sqlite3
import threading
from functools import lru_cache
from typing import Any, Iterable

from .config import get_settings

CONTAINERS = ("runs", "findings", "feedback", "overrides", "deliveries")


class SqliteStore:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("""CREATE TABLE IF NOT EXISTS docs (container TEXT, pk TEXT, id TEXT, data TEXT,
                              updated REAL DEFAULT (julianday('now')), PRIMARY KEY (container, pk, id))""")
        self._conn.commit()

    def upsert(self, container: str, doc: dict) -> dict:
        with self._lock:
            self._conn.execute("INSERT OR REPLACE INTO docs (container, pk, id, data, updated) VALUES (?, ?, ?, ?, julianday('now'))",
                               (container, str(doc.get("pk", "")), str(doc["id"]), json.dumps(doc, default=str)))
            self._conn.commit()
        return doc

    def get(self, container: str, id: str, pk: str | None = None) -> dict | None:
        with self._lock:
            if pk is None:
                row = self._conn.execute("SELECT data FROM docs WHERE container=? AND id=?", (container, id)).fetchone()
            else:
                row = self._conn.execute("SELECT data FROM docs WHERE container=? AND pk=? AND id=?", (container, pk, id)).fetchone()
        return json.loads(row[0]) if row else None

    def query(self, container: str, pk: str | None = None, limit: int = 1000) -> list[dict]:
        with self._lock:
            if pk is None:
                rows = self._conn.execute("SELECT data FROM docs WHERE container=? ORDER BY updated DESC LIMIT ?",
                                          (container, limit)).fetchall()
            else:
                rows = self._conn.execute("SELECT data FROM docs WHERE container=? AND pk=? ORDER BY updated DESC LIMIT ?",
                                          (container, pk, limit)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def delete(self, container: str, id: str, pk: str | None = None) -> None:
        with self._lock:
            if pk is None:
                self._conn.execute("DELETE FROM docs WHERE container=? AND id=?", (container, id))
            else:
                self._conn.execute("DELETE FROM docs WHERE container=? AND pk=? AND id=?", (container, pk, id))
            self._conn.commit()

    def insert_if_absent(self, container: str, doc: dict) -> bool:
        """Atomic create; returns False if the document already exists (webhook dedupe)."""
        with self._lock:
            try:
                self._conn.execute("INSERT INTO docs (container, pk, id, data) VALUES (?, ?, ?, ?)",
                                   (container, str(doc.get("pk", "")), str(doc["id"]), json.dumps(doc, default=str)))
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False


class CosmosStore:
    def __init__(self, endpoint: str, database: str, key: str | None = None):
        from azure.cosmos import CosmosClient, PartitionKey

        if key:
            # Key auth (local development): the data plane may create the database and containers.
            self._client = CosmosClient(endpoint, credential=key)
            self._db = self._client.create_database_if_not_exists(database)
            self._c = {name: self._db.create_container_if_not_exists(id=name, partition_key=PartitionKey(path="/pk"))
                       for name in CONTAINERS}
        else:
            # Entra ID (managed identity): data-plane RBAC cannot create resources, so the database and
            # containers are provisioned by infra/deploy.sh and only opened here.
            from .azure import credential

            self._client = CosmosClient(endpoint, credential=credential())
            self._db = self._client.get_database_client(database)
            self._c = {name: self._db.get_container_client(name) for name in CONTAINERS}

    def upsert(self, container: str, doc: dict) -> dict:
        doc = {**doc, "pk": str(doc.get("pk", ""))}
        self._c[container].upsert_item(json.loads(json.dumps(doc, default=str)))
        return doc

    def get(self, container: str, id: str, pk: str | None = None) -> dict | None:
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            if pk is not None:
                return self._c[container].read_item(item=id, partition_key=pk)
            items = list(self._c[container].query_items("SELECT * FROM c WHERE c.id=@id",
                                                        parameters=[{"name": "@id", "value": id}],
                                                        enable_cross_partition_query=True))
            return items[0] if items else None
        except CosmosResourceNotFoundError:
            return None

    def query(self, container: str, pk: str | None = None, limit: int = 1000) -> list[dict]:
        if pk is None:
            q = self._c[container].query_items(f"SELECT TOP {int(limit)} * FROM c ORDER BY c._ts DESC",
                                               enable_cross_partition_query=True)
        else:
            q = self._c[container].query_items(f"SELECT TOP {int(limit)} * FROM c WHERE c.pk=@pk ORDER BY c._ts DESC",
                                               parameters=[{"name": "@pk", "value": pk}], partition_key=pk)
        return list(q)

    def delete(self, container: str, id: str, pk: str | None = None) -> None:
        doc = self.get(container, id, pk)
        if doc:
            self._c[container].delete_item(item=id, partition_key=doc["pk"])

    def insert_if_absent(self, container: str, doc: dict) -> bool:
        from azure.cosmos.exceptions import CosmosResourceExistsError

        try:
            self._c[container].create_item({**doc, "pk": str(doc.get("pk", ""))})
            return True
        except CosmosResourceExistsError:
            return False


@lru_cache(maxsize=1)
def get_store():
    s = get_settings()
    if s.cosmos_endpoint:
        return CosmosStore(s.cosmos_endpoint, s.cosmos_db, s.cosmos_key)
    return SqliteStore(str(s.data_dir / "codeguardian.db"))


def bulk_upsert(container: str, docs: Iterable[dict]) -> None:
    store = get_store()
    for d in docs:
        store.upsert(container, d)


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []
