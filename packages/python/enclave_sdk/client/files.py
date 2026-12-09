"""File reads, writes, listings, and mutations inside one workspace."""


from __future__ import annotations

import json

from ..models import FileEntry
from ..errors import EnclaveProtocolError
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _error_from, _idempotency_key

class Files:
    """File reads, writes, listings, and mutations inside one workspace."""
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

    def stat(self, path: str) -> FileEntry:
        """Stat one path (same entry shape `list` returns per entry)."""
        entry = self.transport.request_json(
            "GET", f"{self.base}/files/stat{query({'path': path})}"
        )
        return FileEntry(
            name=str(entry.get("name", "")),
            path=str(entry.get("path", "")),
            kind=str(entry.get("kind", "")),
            size=int(entry.get("size", 0)),
            mode=int(entry.get("mode", 0)),
            mtime=entry.get("mtime"),
        )

    def mkdir(self, path: str, parents: bool = False) -> FileEntry:
        """Create a directory; `parents` creates the whole chain."""
        self.transport.request_json(
            "POST",
            f"{self.base}/files/mkdir{query({'path': path, 'parents': str(parents).lower()})}",
            {},
        )
        return self.stat(path)

    def remove(self, path: str, recursive: bool = False) -> dict[str, Any]:
        """Remove a file, or a directory tree with `recursive=True`."""
        return self.transport.request_json(
            "DELETE",
            f"{self.base}/files{query({'path': path, 'recursive': str(recursive).lower()})}",
        )

    def rename(
        self, source: str, dest: str, overwrite: bool = False
    ) -> dict[str, Any]:
        """Move a file or directory within the workspace."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/files/rename",
            {"from": source, "to": dest, "overwrite": overwrite},
        )

    def copy(
        self,
        source: str,
        dest: str,
        overwrite: bool = False,
        recursive: bool = False,
    ) -> dict[str, Any]:
        """Copy a file within the workspace; directories need `recursive`."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/files/copy",
            {
                "from": source,
                "to": dest,
                "overwrite": overwrite,
                "recursive": recursive,
            },
        )

    def checksum(self, path: str) -> dict[str, Any]:
        """Streaming SHA-256 of one regular file."""
        return self.transport.request_json(
            "GET", f"{self.base}/files/checksum{query({'path': path})}"
        )

    def read_range(self, path: str, offset: int, length: int) -> bytes:
        """Read one byte range of `path` without downloading the rest."""
        status, payload = self.transport.raw(
            "GET",
            f"{self.base}/files{query({'path': path, 'offset': offset, 'length': length})}",
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return payload

    def read_archive(self, path: str, format: str = "tar.gz") -> bytes:
        """Download directory `path` as a tar archive (daemon-rendered)."""
        status, payload = self.transport.raw(
            "GET", f"{self.base}/files{query({'path': path, 'archive': format})}"
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return payload

    def upload_archive(self, path: str, data: bytes) -> dict[str, Any]:
        """Upload a tar/tar.gz archive, extracted into directory `path`.

        The daemon accepts regular files/directories only; symlink,
        hardlink, and device entries are refused. The summary carries
        `extracted_entries`.
        """
        return self.write_stream(path, data, archive=True)

    def write_stream(
        self,
        path: str,
        data: bytes,
        overwrite: bool = True,
        mode: int | None = None,
        archive: bool = False,
    ) -> dict[str, Any]:
        """Stream an upload over a framed connection (atomic publish)."""
        import struct as _struct

        def frame(kind: int, payload: bytes) -> bytes:
            return bytes([kind]) + _struct.pack(">I", len(payload)) + payload

        sock, head, _ = self.transport.upgrade(f"{self.base}/files/stream")
        try:
            meta: dict[str, Any] = {
                "path": path,
                "overwrite": overwrite,
                "size": len(data),
            }
            if mode is not None:
                meta["mode"] = mode
            if archive:
                meta["archive"] = True
            sock.sendall(frame(0x0A, json.dumps(meta).encode()))
            for start in range(0, len(data), 64 * 1024):
                sock.sendall(frame(0x03, data[start : start + 64 * 1024]))
            sock.sendall(frame(0x04, json.dumps({"exit_code": 0}).encode()))
            buffer = head
            while True:
                while len(buffer) < 5:
                    chunk = sock.recv(65536)
                    if not chunk:
                        raise EnclaveProtocolError(
                            "upload connection closed before reply"
                        )
                    buffer += chunk
                length = int.from_bytes(buffer[1:5], "big")
                while len(buffer) < 5 + length:
                    chunk = sock.recv(65536)
                    if not chunk:
                        raise EnclaveProtocolError(
                            "upload connection closed before reply"
                        )
                    buffer += chunk
                kind, payload = buffer[0], buffer[5 : 5 + length]
                buffer = buffer[5 + length :]
                if kind == 0x0A:
                    return json.loads(payload)
                if kind == 0x05:
                    raise EnclaveProtocolError(
                        f"upload failed: {payload.decode(errors='replace')}"
                    )
        finally:
            sock.close()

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
