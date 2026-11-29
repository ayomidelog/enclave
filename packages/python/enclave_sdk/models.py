from __future__ import annotations

from dataclasses import dataclass
from typing import Any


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
class FileEntry:
    name: str
    path: str
    kind: str
    size: int
    mode: int
    mtime: str | None


@dataclass(frozen=True)
class Operation:
    operation_id: str
    kind: str
    state: str
    project: str
    target: dict[str, str]
    actor: dict[str, Any]
    started_at: str
    finished_at: str | None
    phases: list[dict[str, Any]]
    result: Any = None
    error: Any = None


@dataclass(frozen=True)
class Event:
    seq: int
    type: str
    at: str
    project: str
    data: Any
    sandbox: str | None = None
    workspace: str | None = None
    operation_id: str | None = None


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
class PreflightCheck:
    check: str
    status: str
    message: str
    remediation: str | None = None
    capability_impact: str | None = None


@dataclass(frozen=True)
class EnsureResult:
    value: Any
    changed: bool
    changes: list[Change]
