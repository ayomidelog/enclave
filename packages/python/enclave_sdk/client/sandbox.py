"""Sandbox collection and sandbox lifecycle handle."""


from __future__ import annotations

from ..models import EnsureResult, MeshLink, SandboxInfo, ServiceEntry, WorkspaceInfo
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _changes, _idempotency_key, _mesh_link, _sandbox, _service_entry, _without_none, _workspace
from .workspace import Workspace

class Sandbox:
    """One sandbox: lifecycle plus its workspaces."""
    def __init__(self, transport: Transport, name: str):
        self.transport = transport
        self.name = name

    @property
    def base(self) -> str:
        """This sandbox's API path prefix."""
        return f"/v1/sandboxes/{segment(self.name)}"

    def get(self) -> SandboxInfo:
        """Read the sandbox record."""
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
        """Create from keyword spec or converge it to match."""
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

    def rebuild(self, **spec: Any) -> EnsureResult:
        """Rebuild from scratch: delete, then ensure from `spec` kwargs.

        The explicit composition (rather than a daemon-side rebuild) keeps
        the semantics visible: a rebuild is a destroy followed by a converge.
        """
        self.delete()
        return self.ensure(**spec)

    def eviction_candidates(self) -> list[dict[str, Any]]:
        """Safe eviction candidates in LRU order (see TS SDK semantics).

        Not leased, not keep_running, least-recent activity first.
        """
        items = self.transport.request_json(
            "GET", f"/v1/sandboxes/{segment(self.name)}/workspaces"
        )

        def activity(item: dict[str, Any]) -> str:
            return (
                item.get("last_process_activity_at")
                or item.get("last_request_at")
                or item.get("last_stopped_at")
                or ""
            )

        candidates = [
            item
            for item in items
            if not item.get("leased") and not item.get("keep_running")
        ]
        candidates.sort(key=activity)
        return candidates

    def delete(self, wait_for_leases_ms: int | None = None) -> dict[str, Any]:
        """Delete the sandbox and its workspaces."""
        body = (
            None
            if wait_for_leases_ms is None
            else {"wait_for_leases_ms": wait_for_leases_ms}
        )
        return self.transport.request_json(
            "DELETE", self.base, body, _idempotency_key()
        )

    def start(self) -> dict[str, Any]:
        """Start a stopped sandbox."""
        return self.transport.request_json("POST", f"{self.base}/start", {}, _idempotency_key())

    def stop(self) -> dict[str, Any]:
        """Stop a running sandbox."""
        return self.transport.request_json("POST", f"{self.base}/stop", {}, _idempotency_key())

    def pause(self) -> dict[str, Any]:
        """Freeze the sandbox cgroup in place."""
        return self.transport.request_json("POST", f"{self.base}/pause", {}, _idempotency_key())

    def resume(self) -> dict[str, Any]:
        """Thaw a paused sandbox."""
        return self.transport.request_json("POST", f"{self.base}/resume", {}, _idempotency_key())

    def workspace(self, name: str) -> "Workspace":
        """A handle for one workspace in this sandbox."""
        return Workspace(self.transport, self.name, name)

    def workspaces(self) -> list[WorkspaceInfo]:
        """List this sandbox's workspaces."""
        return [
            _workspace(item)
            for item in self.transport.request_json("GET", f"{self.base}/workspaces")
        ]

    def services(self) -> list[ServiceEntry]:
        """List this sandbox's workspaces as discoverable services."""
        return [
            _service_entry(item)
            for item in self.transport.request_json("GET", f"{self.base}/services")
        ]

    def mesh_links(self) -> list[MeshLink]:
        """List this sandbox's mesh links."""
        return [
            _mesh_link(item)
            for item in self.transport.request_json("GET", f"{self.base}/mesh/links")
        ]

    def mesh_add(
        self,
        from_workspace: str,
        to_workspace: str,
        port: int,
        protocol: str = "tcp",
    ) -> list[MeshLink]:
        """Allow one workspace to open connections to another on a port."""
        return [
            _mesh_link(item)
            for item in self.transport.request_json(
                "POST",
                f"{self.base}/mesh/links",
                {
                    "from": from_workspace,
                    "to": to_workspace,
                    "port": port,
                    "protocol": protocol,
                },
                _idempotency_key(),
            )
        ]

    def mesh_remove(
        self,
        from_workspace: str,
        to_workspace: str,
        port: int,
        protocol: str = "tcp",
    ) -> list[MeshLink]:
        """Remove a mesh link."""
        return [
            _mesh_link(item)
            for item in self.transport.request_json(
                "DELETE",
                f"{self.base}/mesh/links"
                + query(
                    {
                        "from": from_workspace,
                        "to": to_workspace,
                        "port": port,
                        "protocol": protocol,
                    }
                ),
                None,
                _idempotency_key(),
            )
        ]


class SandboxTemplates:
    """Sandbox templates: named, reusable sandbox definitions."""

    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self) -> list[dict[str, Any]]:
        """List sandbox templates."""
        return self.transport.request_json("GET", "/v1/sandbox-templates")

    def build(self, sandbox: str, name: str) -> dict[str, Any]:
        """Build (or rebuild) a template named `name` from sandbox `sandbox`."""
        return self.transport.request_json(
            "POST", "/v1/sandbox-templates", {"sandbox": sandbox, "name": name}
        )

    def remove(self, name: str) -> dict[str, Any]:
        """Remove a sandbox template by name."""
        return self.transport.request_json(
            "DELETE", f"/v1/sandbox-templates/{segment(name)}"
        )
