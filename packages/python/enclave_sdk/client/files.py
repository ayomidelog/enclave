"""File reads, writes, and listings inside one workspace."""


from __future__ import annotations

import json

from ..models import FileEntry
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _error_from, _idempotency_key

class Files:
    """File reads, writes, and listings inside one workspace."""
    def __init__(self, transport: Transport, sandbox: str, workspace: str):
        self.transport = transport
        self.sandbox = sandbox
        self.workspace = workspace

    @property
    def base(self) -> str:
        """This file tree's API path prefix."""
        return (
            f"/v1/sandboxes/{segment(self.sandbox)}/workspaces/"
            f"{segment(self.workspace)}"
        )

    def read(self, path: str) -> bytes:
        """Read `path` as bytes."""
        status, payload = self.transport.raw(
            "GET", f"{self.base}/files{query({'path': path})}"
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return payload

    def write(self, path: str, data: bytes, overwrite: bool = True) -> dict[str, Any]:
        """Write `data` to `path`, overwriting unless told otherwise."""
        status, payload = self.transport.raw(
            "PUT",
            f"{self.base}/files{query({'path': path, 'overwrite': str(overwrite).lower()})}",
            data,
            _idempotency_key(),
            content_type="application/octet-stream",
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return json.loads(payload).get("data")

    def list(self, path: str, recursive: bool = False) -> list[FileEntry]:
        """List `path`, descending when recursive."""
        entries = self.transport.request_json(
            "GET", f"{self.base}/ls{query({'path': path, 'recursive': str(recursive).lower()})}"
        )
        return [
            FileEntry(
                name=str(entry.get("name", "")),
                path=str(entry.get("path", "")),
                kind=str(entry.get("kind", "")),
                size=int(entry.get("size", 0)),
                mode=int(entry.get("mode", 0)),
                mtime=entry.get("mtime"),
            )
            for entry in entries
        ]
