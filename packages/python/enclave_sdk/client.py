from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any, Iterator

from .errors import EnclaveConnectionError, EnclaveError
from .exec_stream import ExecStream
from .frame_stream import FrameStream
from .remote import RemoteOptions
from .models import (
    Change,
    EnsureResult,
    Event,
    ExecResult,
    FileEntry,
    Lease,
    LeaseTarget,
    LeaseView,
    OnRelease,
    Operation,
    OperationActor,
    OperationPhase,
    OperationTarget,
    PreflightCheck,
    SandboxInfo,
    WorkspaceInfo,
)
from .transport import Transport, query, segment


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


class Enclave:
    def __init__(self, transport: Transport):
        self.transport = transport
        self.operations = Operations(transport)
        self.leases = Leases(transport)
        self.templates = Templates(transport)
        self.network = Network(transport)

    @classmethod
    def connect(
        cls,
        socket_path: str | None = None,
        timeout: float = 300.0,
        client_name: str | None = None,
        project: str | None = None,
        remote: RemoteOptions | None = None,
    ) -> "Enclave":
        import os

        if socket_path is not None and remote is not None:
            raise ValueError("connect takes either socket_path or remote, not both")
        path = (
            socket_path
            or os.environ.get("ENCLAVE_SOCKET")
            or (
                f"{os.environ['XDG_RUNTIME_DIR']}/enclave/manager.sock"
                if os.environ.get("XDG_RUNTIME_DIR")
                else "/run/enclave/manager.sock"
            )
        )
        transport = Transport(
            path,
            timeout=timeout,
            client_name=client_name or "enclave-sdk-python/0.1.0",
            project=project,
            tls=remote,
            token=remote.token if remote is not None else None,
        )
        enclave = cls(transport)
        enclave.info()
        return enclave

    def info(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/daemon")

    def wait_ready(self, timeout: float = 30.0) -> None:
        import time

        started = time.monotonic()
        while True:
            try:
                self.transport.request_json("GET", "/v1/daemon/wait-ready?timeout_ms=1000")
                return
            except EnclaveError:
                raise
            except EnclaveConnectionError:
                pass
            if time.monotonic() - started >= timeout:
                raise EnclaveConnectionError(
                    f"daemon did not become ready within {timeout} s"
                )
            time.sleep(0.1)

    def health(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/daemon/health")

    def stats(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/stats")

    def shutdown_project(
        self,
        mode: str = "stop",
        timeout_ms: int = 60_000,
        wait: bool = True,
        wait_for_leases_ms: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "mode": mode,
            "timeout_ms": timeout_ms,
            "wait": wait,
        }
        if wait_for_leases_ms is not None:
            body["wait_for_leases_ms"] = wait_for_leases_ms
        return self.transport.request_json(
            "POST",
            "/v1/project/shutdown",
            body,
            idempotency_key or _idempotency_key(),
        )

    def preflight(self) -> tuple[bool, list[PreflightCheck]]:
        data = self.transport.request_json("GET", "/v1/host/preflight")
        return bool(data.get("ok")), [
            PreflightCheck(
                check=str(check.get("check", "")),
                status=str(check.get("status", "")),
                message=str(check.get("message", "")),
                remediation=check.get("remediation"),
                capability_impact=check.get("capability_impact"),
            )
            for check in data.get("checks", [])
        ]

    def sandboxes(self) -> list[SandboxInfo]:
        return [
            _sandbox(item)
            for item in self.transport.request_json("GET", "/v1/sandboxes")
        ]

    def sandbox(self, name: str) -> "Sandbox":
        return Sandbox(self.transport, name)

    def events(
        self,
        since: int | None = None,
        sandbox: str | None = None,
        workspace: str | None = None,
        event_type: str | None = None,
    ) -> Iterator[Event]:
        path = (
            "/v1/events"
            + query(
                {
                    "since": since,
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "type": event_type,
                }
            )
        )
        data_lines: list[str] = []
        for line in self.transport.stream("GET", path):
            text = line.decode(errors="replace").rstrip("\r\n")
            if not text:
                if data_lines:
                    payload = json.loads("\n".join(data_lines))
                    yield Event(
                        seq=payload["seq"],
                        type=payload["type"],
                        at=payload["at"],
                        project=payload["project"],
                        data=payload.get("data"),
                        sandbox=payload.get("sandbox"),
                        workspace=payload.get("workspace"),
                        operation_id=payload.get("operation_id"),
                    )
                    data_lines = []
                continue
            if text.startswith("data:"):
                data_lines.append(text[5:].lstrip())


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


class Workspace:
    def __init__(self, transport: Transport, sandbox: str, name: str):
        self.transport = transport
        self.sandbox = sandbox
        self.name = name
        self.files = Files(transport, sandbox, name)

    @property
    def base(self) -> str:
        return (
            f"/v1/sandboxes/{segment(self.sandbox)}/workspaces/{segment(self.name)}"
        )

    def get(self) -> WorkspaceInfo:
        return _workspace(self.transport.request_json("GET", self.base))

    def status(self) -> dict[str, Any]:
        return self.transport.request_json("GET", f"{self.base}/status")

    def stats(self) -> dict[str, Any]:
        return self.transport.request_json("GET", f"{self.base}/stats")

    def ensure(
        self,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        cpu_percent: float | None = None,
        max_procs: int | None = None,
        workspace_dir: str | None = None,
        owner: str | None = None,
        auth: list[str] | None = None,
        env_tokens: list[str] | None = None,
        ports: list[str] | None = None,
        network: dict[str, Any] | None = None,
        idle_stop_after_secs: int | None = None,
        keep_running: bool | None = None,
        start: bool = True,
        allow_restart: bool = False,
        wait_condition: str = "running",
        timeout_ms: int = 30_000,
        idempotency_key: str | None = None,
    ) -> EnsureResult:
        limits = _without_none(
            {
                "memory_mb": memory_mb,
                "disk_mb": disk_mb,
                "cpu_percent": cpu_percent,
                "max_procs": max_procs,
            }
        )
        body: dict[str, Any] = {
            "start": start,
            "allow_restart": allow_restart,
            "wait": {"condition": wait_condition, "timeout_ms": timeout_ms},
        }
        body.update(limits)
        for name, value in {
            "workspace_dir": workspace_dir,
            "owner": owner,
            "auth": auth,
            "env_tokens": env_tokens,
            "ports": ports,
            "network": network,
            "idle_stop_after_secs": idle_stop_after_secs,
            "keep_running": keep_running,
        }.items():
            if value is not None:
                body[name] = value
        data = self.transport.request_json(
            "PUT", self.base, body, idempotency_key or _idempotency_key()
        )
        return EnsureResult(
            value=_workspace(data.get("workspace", {})),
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

    def stream_file(
        self, path: str, follow: bool = False, offset: int = 0
    ) -> FrameStream:
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/files/stream"
            + query({"path": path, "follow": str(follow).lower(), "offset": offset}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def stream_logs(
        self, follow: bool = False, tail: int | None = None
    ) -> FrameStream:
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/logs/stream"
            + query({"follow": str(follow).lower(), "tail": tail}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def stream_stats(self, interval_ms: int = 1000) -> FrameStream:
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/stats/stream" + query({"interval_ms": interval_ms}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def exec_stream(
        self,
        argv: list[str],
        cwd: str = "/home",
        pty: bool = False,
        rows: int = 24,
        cols: int = 80,
    ) -> ExecStream:
        if not argv:
            raise ValueError("streaming exec requires a command")
        path = f"{self.base}/exec/stream"
        sock, head, headers = self.transport.upgrade(
            path,
            {
                "argv": argv,
                "cwd": cwd,
                "pty": pty,
                "rows": rows,
                "cols": cols,
            },
        )
        return ExecStream(
            sock, head, headers.get("enclave-job-id", ""), self.transport.peer
        )

    def exec(
        self,
        argv: list[str],
        cwd: str = "/home",
        env: dict[str, str] | None = None,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        strict_cwd: bool = True,
        scrub: bool = True,
        idempotency_key: str | None = None,
    ) -> ExecResult:
        body = {
            "argv": argv,
            "cwd": cwd,
            "env": env,
            "timeout_ms": timeout_ms,
            "max_output_bytes": max_output_bytes,
            "strict_cwd": strict_cwd,
            "scrub": scrub,
        }
        data = self.transport.request_json(
            "POST",
            f"{self.base}/exec",
            _without_none(body),
            idempotency_key or _idempotency_key(),
        )
        return ExecResult(
            exit_code=int(data.get("exit_code", 0)),
            signal=data.get("signal"),
            stdout=base64.b64decode(data.get("stdout_base64", "")),
            stderr=base64.b64decode(data.get("stderr_base64", "")),
            truncated=bool(data.get("truncated", False)),
            duration_ms=int(data.get("duration_ms", 0)),
            effective_cwd=str(data.get("effective_cwd", cwd)),
            job_id=data.get("job_id"),
        )

    def snapshots(self) -> list[dict[str, Any]]:
        return self.transport.request_json("GET", f"{self.base}/snapshots")

    def create_snapshot(self, name: str | None = None) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/snapshots",
            _without_none({"name": name}),
            _idempotency_key(),
        )

    def restore_snapshot(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/snapshots/{segment(name)}/restore",
            {"snapshot": name},
            _idempotency_key(),
        )

    def delete_snapshot(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE",
            f"{self.base}/snapshots/{segment(name)}",
            None,
            _idempotency_key(),
        )

    def verify_snapshot(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "GET", f"{self.base}/snapshots/{segment(name)}/verify"
        )

    def diff_snapshots(self, before: str, after: str) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            f"{self.base}/snapshots/diff"
            + query({"a": before, "b": after}),
        )

    def download_archive(self, name: str, offset: int = 0) -> FrameStream:
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/snapshots/{segment(name)}/archive"
            + query({"offset": offset}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def upload_chunk(
        self,
        session: str,
        offset: int,
        final_chunk: bool,
        data: bytes,
        name: str | None = None,
        replace: bool = False,
    ) -> dict[str, Any]:
        status, payload = self.transport.raw(
            "POST",
            f"{self.base}/snapshots/import-stream"
            + query(
                {
                    "session": session,
                    "offset": offset,
                    "final": str(final_chunk).lower(),
                    "replace": str(replace).lower(),
                    "name": name,
                }
            ),
            data,
            content_type="application/octet-stream",
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return json.loads(payload).get("data")

    def processes(
        self, detached: bool | None = None, tree: bool | None = None
    ) -> list[dict[str, Any]]:
        return self.transport.request_json(
            "GET",
            f"{self.base}/processes"
            + query({"detached": detached, "tree": tree}),
        )

    def process(self, pid: int) -> dict[str, Any]:
        return self.transport.request_json(
            "GET", f"{self.base}/processes/{pid}"
        )

    def kill(self, pid: int) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/{pid}/kill",
            None,
            _idempotency_key(),
        )

    def kill_all(self, grace_ms: int = 3000) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/kill-all",
            {"grace_ms": grace_ms},
            _idempotency_key(),
        )

    def jobs(self) -> list[dict[str, Any]]:
        return self.transport.request_json("GET", f"{self.base}/jobs")

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/jobs/{segment(job_id)}/cancel",
            None,
            _idempotency_key(),
        )

    def signal(self, pid: int, signal: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/{pid}/signal",
            {"signal": signal},
            _idempotency_key(),
        )

    def network(self) -> dict[str, Any]:
        return self.transport.request_json("GET", f"{self.base}/network")

    def set_network(self, policy: dict[str, Any]) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT", f"{self.base}/network", {"network": policy}, _idempotency_key()
        )

    def set_network_policy(
        self, policy: dict[str, Any], preset_ref: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            f"{self.base}/network",
            _without_none({"policy": policy, "preset_ref": preset_ref}),
            _idempotency_key(),
        )

    def add_network_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        return self.transport.request_json(
            "POST", f"{self.base}/network/rules", {"rule": rule}, _idempotency_key()
        )

    def remove_network_rule(self, rule_id: str) -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE",
            f"{self.base}/network/rules/{segment(rule_id)}",
            None,
            _idempotency_key(),
        )

    def set_network_mode(self, mode: str) -> dict[str, Any]:
        if mode not in ("enforce", "monitor", "learn"):
            raise ValueError(f"mode must be enforce, monitor, or learn, got {mode!r}")
        return self.transport.request_json(
            "POST", f"{self.base}/network/mode", {"mode": mode}, _idempotency_key()
        )

    def validate_network(self, policy: dict[str, Any]) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/network/validate",
            {"policy": policy},
            _idempotency_key(),
        )

    def explain_network(
        self,
        target: str,
        method: str | None = None,
        port: int | None = None,
        ip: str | None = None,
        tier: str | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/network/explain",
            _without_none(
                {"target": target, "method": method, "port": port, "ip": ip, "tier": tier}
            ),
            _idempotency_key(),
        )

    def save_network_profile(
        self, name: str, policy: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            f"{self.base}/network/profile/{segment(name)}",
            {} if policy is None else {"policy": policy},
            _idempotency_key(),
        )

    def use_network_profile(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/network/profile/{segment(name)}/use",
            {},
            _idempotency_key(),
        )

    def network_summary(self, top: int | None = None) -> dict[str, Any]:
        return self.transport.request_json(
            "GET", f"{self.base}/network/summary" + query({"top": top})
        )

    def network_log(
        self,
        verdict: str | None = None,
        name: str | None = None,
        since: str | None = None,
        since_seq: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        if verdict is not None and verdict not in ("allow", "deny", "would_deny"):
            raise ValueError(
                f"verdict must be 'allow', 'deny', or 'would_deny', got {verdict!r}"
            )
        return self.transport.request_json(
            "GET",
            f"{self.base}/network/log"
            + query(
                {
                    "verdict": verdict,
                    "name": name,
                    "since": since,
                    "since_seq": since_seq,
                    "limit": limit,
                }
            ),
        )

    def clone(
        self,
        new_name: str,
        from_snapshot: str | None = None,
        quiesce: bool = False,
        limits: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/clone",
            _without_none(
                {
                    "as": new_name,
                    "from_snapshot": from_snapshot,
                    "quiesce": quiesce,
                    "limits": limits,
                }
            ),
            _idempotency_key(),
        )

    def clone_many(
        self,
        names: list[str],
        from_snapshot: str | None = None,
        quiesce: bool = False,
        keep_partial: bool = False,
        limits: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"{self.base}/clone",
            _without_none(
                {
                    "names": list(names),
                    "from_snapshot": from_snapshot,
                    "quiesce": quiesce,
                    "keep_partial": keep_partial,
                    "limits": limits,
                }
            ),
            _idempotency_key(),
        )


class Files:
    def __init__(self, transport: Transport, sandbox: str, workspace: str):
        self.transport = transport
        self.sandbox = sandbox
        self.workspace = workspace

    @property
    def base(self) -> str:
        return (
            f"/v1/sandboxes/{segment(self.sandbox)}/workspaces/"
            f"{segment(self.workspace)}"
        )

    def read(self, path: str) -> bytes:
        status, payload = self.transport.raw(
            "GET", f"{self.base}/files{query({'path': path})}"
        )
        if status < 200 or status >= 300:
            raise _error_from(status, payload)
        return payload

    def write(self, path: str, data: bytes, overwrite: bool = True) -> dict[str, Any]:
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


class Leases:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self) -> list[Lease]:
        return [
            _lease(item) for item in self.transport.request_json("GET", "/v1/leases")
        ]

    def get(self, lease_id: str) -> Lease:
        return _lease(
            self.transport.request_json(
                "GET", f"/v1/leases/{segment(lease_id)}"
            )
        )

    def acquire(
        self,
        target: dict[str, str] | None = None,
        holder: str | None = None,
        ttl_ms: int | None = None,
        on_release: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Lease:
        body = {
            "target": target,
            "holder": holder,
            "ttl_ms": ttl_ms,
            "on_release": on_release,
        }
        return _lease(
            self.transport.request_json(
                "POST",
                "/v1/leases",
                _without_none(body),
                idempotency_key or _idempotency_key(),
            )
        )

    def renew(self, lease_id: str, ttl_ms: int = 60_000) -> Lease:
        return _lease(
            self.transport.request_json(
                "POST",
                f"/v1/leases/{segment(lease_id)}/renew",
                {"ttl_ms": ttl_ms},
                _idempotency_key(),
            )
        )

    def release(self, lease_id: str) -> Lease:
        return _lease(
            self.transport.request_json(
                "DELETE",
                f"/v1/leases/{segment(lease_id)}",
                None,
                _idempotency_key(),
            )
        )

    def acquire_bound(
        self,
        target: dict[str, str] | None = None,
        holder: str | None = None,
        ttl_ms: int | None = None,
        on_release: dict[str, Any] | None = None,
    ) -> "BoundLease":
        body = _without_none(
            {
                "target": target,
                "holder": holder,
                "ttl_ms": ttl_ms,
                "on_release": on_release,
                "bind": True,
            }
        )
        lease, connection = self.transport.request_held("POST", "/v1/leases", body)
        return BoundLease(self.transport, _lease(lease), connection)


class BoundLease:
    """A lease held by an open connection; closing releases it."""

    def __init__(self, transport, lease: Lease, connection) -> None:
        self.transport = transport
        self.lease = lease
        self._connection = connection
        self._released = False

    @property
    def lease_id(self) -> str:
        return self.lease.lease_id

    def release(self) -> Lease:
        if self._released:
            return self.lease
        self._released = True
        try:
            return _lease(
                self.transport.request_json(
                    "DELETE",
                    f"/v1/leases/{segment(self.lease_id)}",
                    None,
                    _idempotency_key(),
                )
            )
        finally:
            self._connection.close()

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._connection.close()

    def __enter__(self) -> "BoundLease":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class Templates:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self, scope: str | None = None) -> list[dict[str, Any]]:
        return self.transport.request_json("GET", "/v1/templates" + query({"scope": scope}))

    def get(
        self, name: str, version: str, scope: str | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            f"/v1/templates/{segment(name)}/{segment(version)}" + query({"scope": scope}),
        )

    def build(
        self,
        sandbox: str,
        workspace: str,
        name: str,
        version: str = "1",
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "sandbox": sandbox,
            "workspace": workspace,
            "name": name,
            "version": version,
        }
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates",
            body,
            idempotency_key or _idempotency_key(),
        )

    def build_file(
        self,
        sandbox: str,
        template: str,
        params: dict[str, Any] | None = None,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"sandbox": sandbox, "template": template}
        if params is not None:
            body["params"] = params
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/build",
            body,
            idempotency_key or _idempotency_key(),
        )

    def instantiate(
        self,
        name: str,
        version: str,
        sandbox: str,
        workspace: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"sandbox": sandbox, "workspace": workspace}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            f"/v1/templates/{segment(name)}/{segment(version)}/instantiate",
            body,
            idempotency_key or _idempotency_key(),
        )

    def remove(
        self, name: str, version: str, scope: str | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE",
            f"/v1/templates/{segment(name)}/{segment(version)}" + query({"scope": scope}),
            None,
            _idempotency_key(),
        )

    def export_template(
        self,
        name: str,
        version: str,
        output: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"output": output}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            f"/v1/templates/{segment(name)}/{segment(version)}/export",
            body,
            idempotency_key or _idempotency_key(),
        )

    def import_template(
        self,
        archive: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"archive": archive}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/import",
            body,
            idempotency_key or _idempotency_key(),
        )

    def fetch(
        self,
        url: str | None = None,
        git: str | None = None,
        rev: str | None = None,
        path: str | None = None,
        digest: str | None = None,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if git is not None:
            body["git"] = git
        if rev is not None:
            body["rev"] = rev
        if path is not None:
            body["path"] = path
        if digest is not None:
            body["digest"] = digest
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/fetch",
            body,
            idempotency_key or _idempotency_key(),
        )


class Network:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list_catalog(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/lists")

    def list_show(self, name: str) -> dict[str, Any]:
        return self.transport.request_json("GET", f"/v1/network/lists/{segment(name)}")

    def list_create(
        self,
        name: str,
        text: str,
        format: str | None = None,
        strict: bool = False,
        feed: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/lists",
            _without_none(
                {"name": name, "format": format, "text": text, "strict": strict, "feed": feed}
            ),
            _idempotency_key(),
        )

    def list_update(
        self,
        name: str,
        text: str,
        format: str | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/versions",
            _without_none({"format": format, "text": text, "strict": strict}),
            _idempotency_key(),
        )

    def list_entries(
        self,
        name: str,
        add: list[str] | None = None,
        remove: list[str] | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/entries",
            _without_none({"add": add, "remove": remove, "strict": strict}),
            _idempotency_key(),
        )

    def list_channel(self, name: str, channel: str, version: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/channels",
            {"channel": channel, "version": version},
            _idempotency_key(),
        )

    def list_refresh(self, name: str | None = None) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/lists/refresh",
            _without_none({"name": name}),
            _idempotency_key(),
        )

    def list_delete(self, name: str, version: str | None = None) -> dict[str, Any]:
        path = (
            f"/v1/network/lists/{segment(name)}/versions/{segment(version)}"
            if version is not None
            else f"/v1/network/lists/{segment(name)}"
        )
        return self.transport.request_json("DELETE", path, None, _idempotency_key())

    def learn_show(
        self,
        workspace: str,
        sandbox: str | None = None,
        top: int | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            "/v1/network/learn"
            + query({"workspace": workspace, "sandbox": sandbox, "top": top, "limit": limit}),
        )

    def learn_generate(
        self,
        workspace: str,
        sandbox: str | None = None,
        verdict: str | None = None,
        min_hits: int | None = None,
        top: int | None = None,
        limit: int | None = None,
        granularity: str | None = None,
        merge: int | None = None,
        exclude: list[str] | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            "/v1/network/learn/generate"
            + query(
                {
                    "workspace": workspace,
                    "sandbox": sandbox,
                    "verdict": verdict,
                    "min_hits": min_hits,
                    "top": top,
                    "limit": limit,
                    "granularity": granularity,
                    "merge": merge,
                    "exclude": ",".join(exclude) if exclude else None,
                }
            ),
        )

    def profile_catalog(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/profiles")

    def profile_show(self, name: str) -> dict[str, Any]:
        return self.transport.request_json("GET", f"/v1/network/profiles/{segment(name)}")

    def profile_set(
        self,
        name: str,
        lists: list[dict[str, Any]],
        description: str | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            f"/v1/network/profiles/{segment(name)}",
            _without_none({"description": description, "lists": lists}),
            _idempotency_key(),
        )

    def profile_delete(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE", f"/v1/network/profiles/{segment(name)}", None, _idempotency_key()
        )

    def ca_show(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "GET", "/v1/network/ca" + query({"project": project})
        )

    def ca_init(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "POST", "/v1/network/ca", {"project": project}, _idempotency_key()
        )

    def ca_rotate(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "POST", "/v1/network/ca/rotate", {"project": project}, _idempotency_key()
        )

    def ca_status(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "GET", "/v1/network/ca/status" + query({"project": project})
        )

    def ca_attach(self, sandbox: str, workspace: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/ca/attach",
            {"sandbox": sandbox, "workspace": workspace},
            _idempotency_key(),
        )

    def ca_detach(self, sandbox: str, workspace: str) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/ca/detach",
            {"sandbox": sandbox, "workspace": workspace},
            _idempotency_key(),
        )

    def stats(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/stats")

    def system_layer_show(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/layers/system")

    def system_layer_set(
        self,
        layer: dict[str, Any],
        reason: str | None = None,
        approved_by: int | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            "/v1/network/layers/system",
            _without_none({"layer": layer, "reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def system_layer_clear(
        self, reason: str | None = None, approved_by: int | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE",
            "/v1/network/layers/system",
            _without_none({"reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def project_layer_show(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "GET", "/v1/network/layers/project" + query({"project": project})
        )

    def project_layer_set(
        self, project: str, layer: dict[str, Any]
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            "/v1/network/layers/project" + query({"project": project}),
            {"layer": layer},
            _idempotency_key(),
        )

    def project_layer_clear(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "DELETE",
            "/v1/network/layers/project" + query({"project": project}),
            None,
            _idempotency_key(),
        )

    def validate(self, policy: dict[str, Any]) -> dict[str, Any]:
        return self.transport.request_json(
            "POST", "/v1/network/validate", {"policy": policy}, _idempotency_key()
        )

    def explain(
        self,
        policy: dict[str, Any],
        target: str,
        method: str | None = None,
        port: int | None = None,
        ip: str | None = None,
        tier: str | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/explain",
            _without_none(
                {
                    "policy": policy,
                    "target": target,
                    "method": method,
                    "port": port,
                    "ip": ip,
                    "tier": tier,
                }
            ),
            _idempotency_key(),
        )

    def log(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        verdict: str | None = None,
        name: str | None = None,
        since: str | None = None,
        since_seq: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            "/v1/network/log"
            + query(
                {
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "verdict": verdict,
                    "name": name,
                    "since": since,
                    "since_seq": since_seq,
                    "limit": limit,
                }
            ),
        )

    def summary(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        top: int | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            "/v1/network/summary"
            + query({"sandbox": sandbox, "workspace": workspace, "top": top}),
        )

    def report(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        since: str | None = None,
        top: int | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "GET",
            "/v1/network/report"
            + query(
                {"sandbox": sandbox, "workspace": workspace, "since": since, "top": top}
            ),
        )

    def list_diff(self, name: str, from_ref: str = "stable", to_ref: str = "stable"):
        return self.transport.request_json(
            "GET",
            f"/v1/network/lists/{segment(name)}/diff"
            + query({"from": from_ref, "to": to_ref}),
        )

    def list_rollback(
        self, name: str, version: str, channel: str | None = None
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/rollback",
            _without_none({"version": version, "channel": channel}),
            _idempotency_key(),
        )

    def presets(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/presets")

    def preset_show(self, name: str) -> dict[str, Any]:
        return self.transport.request_json(
            "GET", f"/v1/network/presets/{segment(name)}"
        )

    def block(
        self,
        target: str,
        reason: str | None = None,
        approved_by: int | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/block",
            _without_none({"target": target, "reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def feeds(self) -> dict[str, Any]:
        return self.transport.request_json("GET", "/v1/network/feeds")

    def feed_set(self, list: str, feed: dict[str, Any]) -> dict[str, Any]:
        return self.transport.request_json(
            "POST",
            "/v1/network/feeds",
            {"list": list, "feed": feed},
            _idempotency_key(),
        )

    def ceiling_get(self, project: str = "default") -> dict[str, Any]:
        return self.transport.request_json(
            "GET", f"/v1/projects/{segment(project)}/ceiling"
        )

    def ceiling_set(
        self,
        project: str,
        denied_presets: list[str] | None = None,
        deny_default_allow: bool = False,
        allow_domains: list[str] | None = None,
        allow_cidrs: list[str] | None = None,
    ) -> dict[str, Any]:
        return self.transport.request_json(
            "PUT",
            f"/v1/projects/{segment(project)}/ceiling",
            {
                "denied_presets": denied_presets or [],
                "deny_default_allow": deny_default_allow,
                "allow_domains": allow_domains or [],
                "allow_cidrs": allow_cidrs or [],
            },
            _idempotency_key(),
        )


class Operations:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(
        self,
        limit: int | None = None,
        kind: str | None = None,
        state: str | None = None,
    ) -> list[Operation]:
        data = self.transport.request_json(
            "GET",
            "/v1/operations"
            + query({"limit": limit, "kind": kind, "state": state}),
        )
        return [_operation(item) for item in data]

    def get(self, operation_id: str) -> Operation:
        return _operation(
            self.transport.request_json(
                "GET", f"/v1/operations/{segment(operation_id)}"
            )
        )

    def cancel(self, operation_id: str) -> Operation:
        return _operation(
            self.transport.request_json(
                "POST", f"/v1/operations/{segment(operation_id)}/cancel"
            )
        )

    def wait_for(
        self,
        operation_id: str,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        on_progress=None,
    ) -> Operation:
        started = time.monotonic()
        seen = -1
        while True:
            operation = self.get(operation_id)
            if len(operation.phases) != seen:
                seen = len(operation.phases)
                if on_progress is not None:
                    on_progress(operation)
            if operation.state not in ("queued", "running"):
                return operation
            if time.monotonic() - started >= timeout:
                raise EnclaveError(
                    {
                        "code": "OPERATION_TIMEOUT",
                        "message": f"operation {operation_id} did not finish within {timeout} s",
                        "retryable": True,
                    },
                    operation_id,
                )
            time.sleep(poll_interval)

    def wait(self, operation_id: str, timeout_ms: int = 30_000) -> Operation:
        return _operation(
            self.transport.request_json(
                "GET",
                f"/v1/operations/{segment(operation_id)}/wait"
                + query({"timeout_ms": timeout_ms}),
            )
        )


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
