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
