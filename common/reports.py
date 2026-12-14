"""Report artefact storage: Azure Blob Storage (Entra ID auth) or local disk."""
from __future__ import annotations

import re
from pathlib import Path

from .config import get_settings

_SAFE = re.compile(r"^[A-Za-z0-9._\-]+$")


def _check(*parts: str) -> None:
    for p in parts:
        if not _SAFE.match(p):
            raise ValueError("invalid report path component")


def _container():
    from azure.storage.blob import BlobServiceClient

    from .azure import credential

    s = get_settings()
    client = BlobServiceClient(s.blob_account_url, credential=credential())
    container = client.get_container_client(s.report_container)
    if not container.exists():
        container.create_container()
    return container


def save(scan_id: str, name: str, data: bytes, content_type: str) -> str:
    _check(scan_id, name)
    s = get_settings()
    if s.blob_account_url:
        from azure.storage.blob import ContentSettings

        _container().upload_blob(f"{scan_id}/{name}", data, overwrite=True,
                                 content_settings=ContentSettings(content_type=content_type))
    else:
        d = s.data_dir / "reports" / scan_id
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
    return f"/api/reports/{scan_id}/{name}"


def load(scan_id: str, name: str) -> bytes | None:
    _check(scan_id, name)
    s = get_settings()
    if s.blob_account_url:
        try:
            return _container().download_blob(f"{scan_id}/{name}").readall()
        except Exception:  # noqa: BLE001
            return None
    p: Path = s.data_dir / "reports" / scan_id / name
    return p.read_bytes() if p.is_file() else None
