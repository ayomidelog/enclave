"""Response mapping, error translation, and idempotency helpers."""

from __future__ import annotations

import json
import uuid

from ..errors import EnclaveError
from ..models import (
    Change,
    Lease,
    LeaseReleaseOutcome,
    LeaseTarget,
    LeaseView,
    OnRelease,
    Operation,
    OperationActor,
    OperationPhase,
    OperationTarget,
    MeshLink,
    PublishedPortSpec,
    SandboxInfo,
    ServiceEntry,
    UsageBucket,
    WorkspaceInfo,
)
from typing import Any

def _idempotency_key() -> str:
    return str(uuid.uuid4())


def _sandbox(data: dict[str, Any]) -> SandboxInfo:
    return SandboxInfo(
        id=str(data.get("id", "")),
        name=str(data.get("name", "")),
        status=str(data.get("status", "")),
        data=data,
    )


def _workspace(data: dict[str, Any]) -> WorkspaceInfo:
    return WorkspaceInfo(
        id=str(data.get("id", "")),
        sandbox_id=str(data.get("sandbox_id", "")),
        name=str(data.get("name", "")),
        status=str(data.get("status", "")),
        data=data,
    )


def _changes(data: dict[str, Any]) -> list[Change]:
    return [
        Change(
            field=str(change.get("field", "")),
            applied=str(change.get("applied", "")),
            previous=change.get("from"),
            current=change.get("to"),
        )
        for change in data.get("changes", [])
        if isinstance(change, dict)
    ]


def _operation(data: dict[str, Any]) -> Operation:
    target = data.get("target") or {}
    actor = data.get("actor") or {}
    return Operation(
        operation_id=str(data.get("operation_id", "")),
        kind=str(data.get("kind", "")),
        state=str(data.get("state", "")),
        project=str(data.get("project", "")),
        target=OperationTarget(
            project=target.get("project"),
            sandbox=target.get("sandbox"),
            workspace=target.get("workspace"),
        ),
        actor=OperationActor(
            uid=int(actor.get("uid", 0)),
            client=actor.get("client"),
        ),
        started_at=str(data.get("started_at", "")),
        finished_at=data.get("finished_at"),
        phases=[
            OperationPhase(
                name=str(phase.get("name", "")),
                ms=int(phase.get("ms", 0)),
            )
            for phase in data.get("phases", [])
        ],
        result=data.get("result"),
        error=data.get("error"),
    )


def _lease(data: dict[str, Any]) -> Lease:
    target = data.get("target") or {}
    release = data.get("on_release") or {}
    return LeaseView(
        lease_id=str(data.get("lease_id", "")),
        holder=str(data.get("holder", "")),
        target=LeaseTarget(
            sandbox=target.get("sandbox"),
            workspace=target.get("workspace"),
            project=target.get("project"),
        ),
        expires_at=str(data.get("expires_at", "")),
        ttl_ms=int(data.get("ttl_ms", 0)),
        on_release=OnRelease(
            workspaces=str(release.get("workspaces", "keep")),
            if_last=release.get("if_last"),
        ),
        uid=int(data.get("uid", 0)),
        connection_bound=bool(data.get("connection_bound", False)),
        project=str(data.get("project", "")),
        best_effort=bool(data.get("best_effort", False)),
    )


def _error_from(status: int, payload: bytes) -> Exception:
    try:
        envelope = json.loads(payload)
        error = envelope.get("error")
        if isinstance(error, dict):
            return EnclaveError(error, envelope.get("operation_id"))
    except json.JSONDecodeError:
        pass
    return ConnectionError(f"daemon returned HTTP {status}")


def _without_none(values: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in values.items() if value is not None}


def _mesh_link(data: dict[str, Any]) -> MeshLink:
    return MeshLink(
        from_workspace=str(data.get("from_workspace", "")),
        port=int(data.get("port", 0)),
        protocol=str(data.get("protocol", "")),
        to_workspace=str(data.get("to_workspace", "")),
    )


def _service_entry(data: dict[str, Any]) -> ServiceEntry:
    return ServiceEntry(
        published_ports=[
            PublishedPortSpec(
                host_ip=str(port.get("host_ip", "")),
                host_port=int(port.get("host_port", 0)),
                protocol=str(port.get("protocol", "")),
                workspace_port=int(port.get("workspace_port", 0)),
            )
            for port in data.get("published_ports", [])
            if isinstance(port, dict)
        ],
        service_name=str(data.get("service_name", "")),
        status=str(data.get("status", "")),
        workspace_id=str(data.get("workspace_id", "")),
        workspace_name=str(data.get("workspace_name", "")),
        bridge_ip=data.get("bridge_ip"),
    )


def _usage_bucket(data: dict[str, Any]) -> UsageBucket:
    return UsageBucket(
        cpu_percent_avg=float(data.get("cpu_percent_avg", 0.0)),
        disk_bytes_avg=float(data.get("disk_bytes_avg", 0.0)),
        memory_bytes_avg=float(data.get("memory_bytes_avg", 0.0)),
        samples=int(data.get("samples", 0)),
        start=str(data.get("start", "")),
        workspaces_avg=float(data.get("workspaces_avg", 0.0)),
        workspaces_max=int(data.get("workspaces_max", 0)),
    )


def _lease_release_outcome(data: dict[str, Any]) -> LeaseReleaseOutcome:
    return LeaseReleaseOutcome(
        lease_id=str(data.get("lease_id", "")),
        released=bool(data.get("released", False)),
        action=str(data.get("action", "")),
        result=data.get("result"),
        error=data.get("error"),
        warning=data.get("warning"),
        if_last=data.get("if_last"),
        if_last_result=data.get("if_last_result"),
        if_last_skipped=data.get("if_last_skipped"),
        if_last_error=data.get("if_last_error"),
        if_last_warning=data.get("if_last_warning"),
    )
