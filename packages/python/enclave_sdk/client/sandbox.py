from __future__ import annotations

from ..models import EnsureResult, SandboxInfo, WorkspaceInfo
from ..transport import Transport, segment
from typing import Any

from ._helpers import _changes, _idempotency_key, _sandbox, _without_none, _workspace
from .workspace import Workspace

class Sandbox:
    def __init__(self, transport: Transport, name: str):
        self.transport = transport
        self.name = name

    @property
    def base(self) -> str:
        return f"/v1/sandboxes/{segment(self.name)}"

    def get(self) -> SandboxInfo:
        return _sandbox(self.transport.request_json("GET", self.base))

    def ensure(
        self,
        suite: str | None = None,
        bootstrap_method: str | None = None,
        image: str | None = None,
        mirror: str | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        cpu_percent: float | None = None,
        max_procs: int | None = None,
        max_running_workspaces: int | None = None,
        start: bool = True,
        idempotency_key: str | None = None,
    ) -> EnsureResult:
        body = {
            "suite": suite,
            "bootstrap_method": bootstrap_method,
            "image": image,
            "mirror": mirror,
            "memory_mb": memory_mb,
            "disk_mb": disk_mb,
            "cpu_percent": cpu_percent,
            "max_procs": max_procs,
            "max_running_workspaces": max_running_workspaces,
            "start": start,
        }
        data = self.transport.request_json(
            "PUT", self.base, _without_none(body), idempotency_key or _idempotency_key()
        )
        return EnsureResult(
            value=_sandbox(data.get("sandbox", {})),
            changed=bool(data.get("changed")),
            changes=_changes(data),
        )

    def delete(self, wait_for_leases_ms: int | None = None) -> dict[str, Any]:
        body = (
            None
            if wait_for_leases_ms is None
            else {"wait_for_leases_ms": wait_for_leases_ms}
        )
        return self.transport.request_json(
            "DELETE", self.base, body, _idempotency_key()
        )

    def start(self) -> dict[str, Any]:
        return self.transport.request_json("POST", f"{self.base}/start", {}, _idempotency_key())

    def stop(self) -> dict[str, Any]:
        return self.transport.request_json("POST", f"{self.base}/stop", {}, _idempotency_key())

    def pause(self) -> dict[str, Any]:
        return self.transport.request_json("POST", f"{self.base}/pause", {}, _idempotency_key())

    def resume(self) -> dict[str, Any]:
        return self.transport.request_json("POST", f"{self.base}/resume", {}, _idempotency_key())

    def workspace(self, name: str) -> "Workspace":
        return Workspace(self.transport, self.name, name)

    def workspaces(self) -> list[WorkspaceInfo]:
        return [
            _workspace(item)
            for item in self.transport.request_json("GET", f"{self.base}/workspaces")
        ]
