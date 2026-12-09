from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .generated import (
    Event,
    EventType,
    FileEntry,
    LeaseTarget,
    LeaseView,
    MeshLink,
    MeshLinks,
    OnRelease,
    Operation,
    OperationActor,
    OperationPhase,
    OperationTarget,
    PreflightCheck,
    PublishedPortSpec,
    ServiceEntry,
    Services,
    UsageBucket,
    UsageHistory,
)

__all__ = [
    "Change",
    "EnsureResult",
    "Event",
    "EventType",
    "ExecResult",
    "FileEntry",
    "Lease",
    "LeaseReleaseOutcome",
    "LeaseTarget",
    "LeaseView",
    "MeshLink",
    "MeshLinks",
    "OnRelease",
    "Operation",
    "OperationActor",
    "OperationPhase",
    "OperationTarget",
    "PreflightCheck",
    "PublishedPortSpec",
    "SandboxInfo",
    "ServiceEntry",
    "Services",
    "UsageBucket",
    "UsageHistory",
    "WorkspaceInfo",
]

# The historic SDK name for the generated wire model.
Lease = LeaseView


@dataclass(frozen=True)
class Change:
    field: str
    applied: str
    previous: Any = None
    current: Any = None


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    signal: str | None
    stdout: bytes
    stderr: bytes
    truncated: bool
    duration_ms: int
    effective_cwd: str
    job_id: str | None = None


@dataclass(frozen=True)
class SandboxInfo:
    id: str
    name: str
    status: str
    data: dict[str, Any]


@dataclass(frozen=True)
class WorkspaceInfo:
    id: str
    sandbox_id: str
    name: str
    status: str
    data: dict[str, Any]


@dataclass(frozen=True)
class EnsureResult:
    value: Any
    changed: bool
    changes: list[Change]


@dataclass(frozen=True)
class LeaseReleaseOutcome:
    """What releasing a lease returns: the outcome, not the lease."""

    lease_id: str
    released: bool
    action: str
    result: Any = None
    error: Any = None
    warning: str | None = None
    if_last: str | None = None
    if_last_result: Any = None
    if_last_skipped: str | None = None
    if_last_error: str | None = None
    if_last_warning: str | None = None


@dataclass(frozen=True)
class CpuStats:
    usage_usec: int | None = None
    percent: float | None = None
    limit_percent: float | None = None
    throttled_usec: int | None = None


@dataclass(frozen=True)
class MemoryStats:
    current_bytes: int | None = None
    peak_bytes: int | None = None
    limit_bytes: int | None = None
    oom_kills: int | None = None
    swap_bytes: int | None = None


@dataclass(frozen=True)
class DiskStats:
    used_bytes: int | None = None
    limit_bytes: int | None = None
    inodes_used: int | None = None
    quota_backed: bool = False


@dataclass(frozen=True)
class PidsStats:
    process_count: int = 0
    task_count: int | None = None
    limit: int | None = None


@dataclass(frozen=True)
class IoStats:
    read_bytes: int | None = None
    write_bytes: int | None = None
    read_iops: int | None = None
    write_iops: int | None = None


@dataclass(frozen=True)
class NetworkStats:
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    connections: int | None = None


@dataclass(frozen=True)
class LifecycleStats:
    state: str = ""
    last_activity_at: str | None = None
    idle_for_ms: int | None = None
    idle_stop_in_ms: int | None = None
    keep_running: bool = False


@dataclass(frozen=True)
class WorkspaceStatsReport:
    id: str
    sandbox_id: str
    name: str
    status: str
    pid: int | None
    cpu: CpuStats
    memory: MemoryStats
    disk: DiskStats
    pids: PidsStats
    io: IoStats
    network: NetworkStats
    lifecycle: LifecycleStats


@dataclass(frozen=True)
class MissingStats:
    sandbox_id: str
    workspace_id: str
    reason: str


@dataclass(frozen=True)
class StatsCollection:
    reports: list[WorkspaceStatsReport]
    missing: list[MissingStats]


@dataclass(frozen=True)
class AggregateStats:
    """Default `/v1/stats` shape: summed counters plus per-workspace items.

    The summed sub-objects (`pids`, `cpu`, `memory`, `disk`, `network`,
    `io`) stay plain dicts: they are daemon-computed sums, not wire models.
    """

    at: str
    count: int
    running: int
    paused: int
    pids: dict[str, Any]
    cpu: dict[str, Any]
    memory: dict[str, Any]
    disk: dict[str, Any]
    network: dict[str, Any]
    io: dict[str, Any]
    items: list[WorkspaceStatsReport]
    missing: list[MissingStats]


@dataclass(frozen=True)
class HealthCheck:
    name: str
    status: str
    data: dict[str, Any]


@dataclass(frozen=True)
class QueueClassStats:
    depth: int
    capacity: int
    oldest_ms: int | None


@dataclass(frozen=True)
class ActiveOperationInfo:
    operation_id: str
    action: str
    target: Any
    project: str
    actor_uid: int
    elapsed_secs: int


@dataclass(frozen=True)
class DaemonHealthReport:
    state: str
    checks: list[HealthCheck]
    queues: dict[str, QueueClassStats]
    active_operations: list[ActiveOperationInfo]
    last_progress_at: str | None
    wedge_detector: dict[str, Any]
    state_dir: str
    socket_path: str


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class DoctorReport:
    status: str
    checks: list[DoctorCheck]


@dataclass(frozen=True)
class RetainedOrphan:
    sandbox_id: str
    workspace_id: str
    workspace_dir: str
    runtime: dict[str, Any]


@dataclass(frozen=True)
class MetadataDisagreement:
    sandbox_id: str
    workspace_id: str | None
    differences: list[str]
    adopted: str


@dataclass(frozen=True)
class RegistryRepairReport:
    added_sandboxes: int = 0
    removed_sandboxes: int = 0
    added_workspaces: int = 0
    removed_workspaces: int = 0
    reconciled_runtime_records: int = 0
    migrated_registry_from_version: int | None = None
    retained_orphans: tuple[RetainedOrphan, ...] = ()
    metadata_disagreements: tuple[MetadataDisagreement, ...] = ()


@dataclass(frozen=True)
class DoctorRepairReport:
    registry: RegistryRepairReport
    unmounted_stale_mounts: int
    foreign_stale_mounts: list[str]
    reconciled_workspace_mounts: int
    reconciled_runtime_records: int
    removed_stale_workspace_cgroups: int
    removed_stale_firewall_rules: int
    stopped_idle_workspaces: int
    pruned_cleanup_entries: int
    daemon_state_consistent: bool


@dataclass(frozen=True)
class RepairSummary:
    unmounted_stale_mounts: int = 0
    reconciled_runtime_records: int = 0
    removed_stale_workspace_cgroups: int = 0
    removed_stale_firewall_rules: int = 0
    stopped_idle_workspaces: int = 0


@dataclass(frozen=True)
class StartupReport:
    previous_exit_clean: bool
    journals_closed: int
    repaired_at: str | None = None
    repairs: RepairSummary | None = None


@dataclass(frozen=True)
class SetupCommandResult:
    exit_code: int
    stdout: str
    stderr: str
    cached: bool
    reason: str | None = None


__all__ += [
    "ActiveOperationInfo",
    "AggregateStats",
    "CpuStats",
    "DaemonHealthReport",
    "DiskStats",
    "DoctorCheck",
    "DoctorRepairReport",
    "DoctorReport",
    "HealthCheck",
    "IoStats",
    "LifecycleStats",
    "MemoryStats",
    "MetadataDisagreement",
    "MissingStats",
    "NetworkStats",
    "PidsStats",
    "QueueClassStats",
    "RegistryRepairReport",
    "RepairSummary",
    "RetainedOrphan",
    "SetupCommandResult",
    "StartupReport",
    "StatsCollection",
    "WorkspaceStatsReport",
]
