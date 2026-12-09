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


def _typed(cls, data: Any, nested: dict[str, Any] | None = None) -> Any:
    """Build a dataclass from a wire dict, converting mapped nested fields.

    Unknown keys are ignored and missing keys fall back to dataclass
    defaults (constructed types here all carry defaults or are fed by
    handlers that always emit the required fields).
    """
    if not isinstance(data, dict):
        return data
    nested = nested or {}
    kwargs: dict[str, Any] = {}
    for field in _dataclass_fields(cls):
        if field.name not in data:
            continue
        value = data[field.name]
        converter = nested.get(field.name)
        if converter is not None and value is not None:
            value = converter(value)
        kwargs[field.name] = value
    return cls(**kwargs)


def _dataclass_fields(cls) -> tuple:
    from dataclasses import fields

    return fields(cls)


def _workspace_stats(data: dict[str, Any]):
    from ..models import (
        CpuStats,
        DiskStats,
        IoStats,
        LifecycleStats,
        MemoryStats,
        NetworkStats,
        PidsStats,
        WorkspaceStatsReport,
    )

    return _typed(
        WorkspaceStatsReport,
        data,
        {
            "cpu": lambda v: _typed(CpuStats, v),
            "memory": lambda v: _typed(MemoryStats, v),
            "disk": lambda v: _typed(DiskStats, v),
            "pids": lambda v: _typed(PidsStats, v),
            "io": lambda v: _typed(IoStats, v),
            "network": lambda v: _typed(NetworkStats, v),
            "lifecycle": lambda v: _typed(LifecycleStats, v),
        },
    )


def _missing_stats(data: dict[str, Any]):
    from ..models import MissingStats

    return _typed(MissingStats, data)


def _stats_collection(data: dict[str, Any]):
    from ..models import StatsCollection

    return StatsCollection(
        reports=[_workspace_stats(item) for item in data.get("reports", [])],
        missing=[_missing_stats(item) for item in data.get("missing", [])],
    )


def _aggregate_stats(data: dict[str, Any]):
    from ..models import AggregateStats

    return AggregateStats(
        at=str(data.get("at", "")),
        count=int(data.get("count", 0)),
        running=int(data.get("running", 0)),
        paused=int(data.get("paused", 0)),
        pids=data.get("pids", {}),
        cpu=data.get("cpu", {}),
        memory=data.get("memory", {}),
        disk=data.get("disk", {}),
        network=data.get("network", {}),
        io=data.get("io", {}),
        items=[_workspace_stats(item) for item in data.get("items", [])],
        missing=[_missing_stats(item) for item in data.get("missing", [])],
    )


def _health_report(data: dict[str, Any]):
    from ..models import (
        ActiveOperationInfo,
        DaemonHealthReport,
        HealthCheck,
        QueueClassStats,
    )

    return DaemonHealthReport(
        state=str(data.get("state", "")),
        checks=[
            HealthCheck(
                name=str(check.get("name", "")),
                status=str(check.get("status", "")),
                data=check,
            )
            for check in data.get("checks", [])
        ],
        queues={
            name: _typed(QueueClassStats, stats)
            for name, stats in data.get("queues", {}).items()
        },
        active_operations=[
            _typed(ActiveOperationInfo, op) for op in data.get("active_operations", [])
        ],
        last_progress_at=data.get("last_progress_at"),
        wedge_detector=data.get("wedge_detector", {}),
        state_dir=str(data.get("state_dir", "")),
        socket_path=str(data.get("socket_path", "")),
    )


def _doctor_report(data: dict[str, Any]):
    from ..models import (
        DoctorCheck,
        DoctorRepairReport,
        DoctorReport,
        MetadataDisagreement,
        RegistryRepairReport,
        RetainedOrphan,
    )

    if "checks" in data:
        return DoctorReport(
            status=str(data.get("status", "")),
            checks=[_typed(DoctorCheck, check) for check in data.get("checks", [])],
        )
    registry = data.get("registry", {})
    return DoctorRepairReport(
        registry=RegistryRepairReport(
            added_sandboxes=int(registry.get("added_sandboxes", 0)),
            removed_sandboxes=int(registry.get("removed_sandboxes", 0)),
            added_workspaces=int(registry.get("added_workspaces", 0)),
            removed_workspaces=int(registry.get("removed_workspaces", 0)),
            reconciled_runtime_records=int(registry.get("reconciled_runtime_records", 0)),
            migrated_registry_from_version=registry.get("migrated_registry_from_version"),
            retained_orphans=tuple(
                _typed(RetainedOrphan, item) for item in registry.get("retained_orphans", [])
            ),
            metadata_disagreements=tuple(
                _typed(MetadataDisagreement, item)
                for item in registry.get("metadata_disagreements", [])
            ),
        ),
        unmounted_stale_mounts=int(data.get("unmounted_stale_mounts", 0)),
        foreign_stale_mounts=list(data.get("foreign_stale_mounts", [])),
        reconciled_workspace_mounts=int(data.get("reconciled_workspace_mounts", 0)),
        reconciled_runtime_records=int(data.get("reconciled_runtime_records", 0)),
        removed_stale_workspace_cgroups=int(data.get("removed_stale_workspace_cgroups", 0)),
        removed_stale_firewall_rules=int(data.get("removed_stale_firewall_rules", 0)),
        stopped_idle_workspaces=int(data.get("stopped_idle_workspaces", 0)),
        pruned_cleanup_entries=int(data.get("pruned_cleanup_entries", 0)),
        daemon_state_consistent=bool(data.get("daemon_state_consistent", False)),
    )


def _startup_report(data: dict[str, Any]):
    from ..models import RepairSummary, StartupReport

    repairs = data.get("repairs")
    return StartupReport(
        previous_exit_clean=bool(data.get("previous_exit_clean", False)),
        journals_closed=int(data.get("journals_closed", 0)),
        repaired_at=data.get("repaired_at"),
        repairs=_typed(RepairSummary, repairs) if isinstance(repairs, dict) else None,
    )


def _setup_result(data: dict[str, Any]):
    from ..models import SetupCommandResult

    return _typed(SetupCommandResult, data)


def _status_report(cls, data: dict[str, Any]) -> Any:
    """Generated status-report dataclasses keep nested wire values as-is."""
    return _typed(cls, data)
