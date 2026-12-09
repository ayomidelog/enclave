"""Workspace handle: lifecycle, exec, files, network, processes, jobs."""


from __future__ import annotations

import base64
import json

from ..exec_stream import ExecStream
from ..frame_stream import FrameStream
from ..generated import WorkspaceStatusReport
from ..models import EnsureResult, ExecResult, WorkspaceInfo, WorkspaceStatsReport
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _changes, _error_from, _idempotency_key, _status_report, _without_none, _workspace, _workspace_stats
from .files import Files

class Workspace:
    """One workspace: lifecycle, exec, files, network, processes, jobs."""
    def __init__(self, transport: Transport, sandbox: str, name: str):
        self.transport = transport
        self.sandbox = sandbox
        self.name = name
        self.files = Files(transport, sandbox, name)

    @property
    def base(self) -> str:
        """This workspace's API path prefix."""
        return (
            f"/v1/sandboxes/{segment(self.sandbox)}/workspaces/{segment(self.name)}"
        )

    def get(self) -> WorkspaceInfo:
        """Read the workspace record."""
        return _workspace(self.transport.request_json("GET", self.base))

    def status(self) -> WorkspaceStatusReport:
        """Lifecycle status and runtime detail."""
        return _status_report(
            WorkspaceStatusReport,
            self.transport.request_json("GET", f"{self.base}/status"),
        )

    def stats(self) -> WorkspaceStatsReport:
        """CPU, memory, process, network, and I/O counters."""
        return _workspace_stats(self.transport.request_json("GET", f"{self.base}/stats"))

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
        """Create from keyword spec or converge it to match."""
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
        """Delete the workspace, optionally waiting for leases."""
        body = (
            None
            if wait_for_leases_ms is None
            else {"wait_for_leases_ms": wait_for_leases_ms}
        )
        return self.transport.request_json(
            "DELETE", self.base, body, _idempotency_key()
        )

    def start(self) -> dict[str, Any]:
        """Start a stopped workspace."""
        return self.transport.request_json("POST", f"{self.base}/start", {}, _idempotency_key())

    def stop(self) -> dict[str, Any]:
        """Stop a running workspace."""
        return self.transport.request_json("POST", f"{self.base}/stop", {}, _idempotency_key())

    def pause(self) -> dict[str, Any]:
        """Freeze the runtime in place, keeping processes and memory."""
        return self.transport.request_json("POST", f"{self.base}/pause", {}, _idempotency_key())

    def resume(self) -> dict[str, Any]:
        """Resume a paused workspace exactly where it froze."""
        return self.transport.request_json("POST", f"{self.base}/resume", {}, _idempotency_key())

    def stream_file(
        self, path: str, follow: bool = False, offset: int = 0
    ) -> FrameStream:
        """Stream one file's bytes with optional follow."""
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/files/stream"
            + query({"path": path, "follow": str(follow).lower(), "offset": offset}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def stream_logs(
        self, follow: bool = False, tail: int | None = None
    ) -> FrameStream:
        """Stream workspace log lines."""
        sock, head, _ = self.transport.upgrade(
            f"{self.base}/logs/stream"
            + query({"follow": str(follow).lower(), "tail": tail}),
            method="GET",
        )
        return FrameStream(sock, head, self.transport.peer)

    def stream_stats(self, interval_ms: int = 1000) -> FrameStream:
        """Stream stat samples on an interval."""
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
        env: dict[str, str] | None = None,
        secrets: dict[str, str] | None = None,
    ) -> ExecStream:
        """Run a command with streaming output, stdin, and cancel."""
        if not argv:
            raise ValueError("streaming exec requires a command")
        path = f"{self.base}/exec/stream"
        body: dict[str, Any] = {
            "argv": argv,
            "cwd": cwd,
            "pty": pty,
            "rows": rows,
            "cols": cols,
        }
        if env is not None:
            body["env"] = env
        if secrets is not None:
            body["secrets"] = [
                {"name": name, "source": source} for name, source in secrets.items()
            ]
        sock, head, headers = self.transport.upgrade(path, body)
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
        background: bool = False,
        keep_running: bool = False,
        ttl_secs: int | None = None,
        stdin: bytes | str | None = None,
        secrets: dict[str, str] | None = None,
    ) -> ExecResult:
        """Run a command buffered and return the scrubbed result."""
        body = {
            "argv": argv,
            "cwd": cwd,
            "env": env,
            "timeout_ms": timeout_ms,
            "max_output_bytes": max_output_bytes,
            "strict_cwd": strict_cwd,
            "scrub": scrub,
            "background": background,
            "keep_running": keep_running,
            "ttl_secs": ttl_secs,
        }
        if stdin is not None:
            raw = stdin.encode() if isinstance(stdin, str) else stdin
            body["stdin_base64"] = base64.b64encode(raw).decode()
        if secrets is not None:
            body["secrets"] = [
                {"name": name, "source": source} for name, source in secrets.items()
            ]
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
        """List snapshots."""
        return self.transport.request_json("GET", f"{self.base}/snapshots")

    def create_snapshot(self, name: str | None = None) -> dict[str, Any]:
        """Snapshot the workspace, named or auto-named."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/snapshots",
            _without_none({"name": name}),
            _idempotency_key(),
        )

    def restore_snapshot(self, name: str) -> dict[str, Any]:
        """Restore the workspace from a snapshot."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/snapshots/{segment(name)}/restore",
            {"snapshot": name},
            _idempotency_key(),
        )

    def delete_snapshot(self, name: str) -> dict[str, Any]:
        """Delete a snapshot."""
        return self.transport.request_json(
            "DELETE",
            f"{self.base}/snapshots/{segment(name)}",
            None,
            _idempotency_key(),
        )

    def verify_snapshot(self, name: str) -> dict[str, Any]:
        """Recompute the tree digest and compare."""
        return self.transport.request_json(
            "GET", f"{self.base}/snapshots/{segment(name)}/verify"
        )

    def diff_snapshots(self, before: str, after: str) -> dict[str, Any]:
        """List paths changed between two snapshots."""
        return self.transport.request_json(
            "GET",
            f"{self.base}/snapshots/diff"
            + query({"a": before, "b": after}),
        )

    def download_archive(self, name: str, offset: int = 0) -> FrameStream:
        """Stream a snapshot archive from an offset."""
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
        """Upload one archive chunk for import."""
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
        """List processes, optionally detached-only or as a tree."""
        return self.transport.request_json(
            "GET",
            f"{self.base}/processes"
            + query({"detached": detached, "tree": tree}),
        )

    def process(self, pid: int) -> dict[str, Any]:
        """Read one process by pid."""
        return self.transport.request_json(
            "GET", f"{self.base}/processes/{pid}"
        )

    def kill(self, pid: int) -> dict[str, Any]:
        """Kill one process."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/{pid}/kill",
            None,
            _idempotency_key(),
        )

    def kill_all(self, grace_ms: int = 3000) -> dict[str, Any]:
        """Kill every workspace process after a grace window."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/kill-all",
            {"grace_ms": grace_ms},
            _idempotency_key(),
        )

    def job(self, job_id: str) -> dict[str, Any] | None:
        """Adopt one job by id from this workspace's job list."""
        return next((j for j in self.jobs() if j.get("id") == job_id), None)

    def wait_for_job(
        self, job_id: str, timeout_ms: int = 30_000, poll_ms: int = 250
    ) -> dict[str, Any]:
        """Poll a job until it reaches a terminal status or the deadline."""
        import time

        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            job = self.job(job_id)
            if job is None:
                raise ValueError(f"job {job_id} not found")
            if str(job.get("status", "")) != "running" or time.monotonic() >= deadline:
                return job
            time.sleep(poll_ms / 1000)

    def jobs(self) -> list[dict[str, Any]]:
        """List durable jobs."""
        return self.transport.request_json("GET", f"{self.base}/jobs")

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        """Cancel one job."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/jobs/{segment(job_id)}/cancel",
            None,
            _idempotency_key(),
        )

    def signal(self, pid: int, signal: str) -> dict[str, Any]:
        """Deliver a whitelisted signal to one process."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/processes/{pid}/signal",
            {"signal": signal},
            _idempotency_key(),
        )

    def network(self) -> dict[str, Any]:
        """Read the workspace network policy."""
        return self.transport.request_json("GET", f"{self.base}/network")

    def set_network(self, policy: dict[str, Any]) -> dict[str, Any]:
        """Replace the workspace network policy live."""
        return self.transport.request_json(
            "PUT", f"{self.base}/network", {"network": policy}, _idempotency_key()
        )

    def set_network_policy(
        self, policy: dict[str, Any], preset_ref: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Replace the policy document, optionally from a preset."""
        return self.transport.request_json(
            "PUT",
            f"{self.base}/network",
            _without_none({"policy": policy, "preset_ref": preset_ref}),
            _idempotency_key(),
        )

    def add_network_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        """Append one rule to the live document."""
        return self.transport.request_json(
            "POST", f"{self.base}/network/rules", {"rule": rule}, _idempotency_key()
        )

    def remove_network_rule(self, rule_id: str) -> dict[str, Any]:
        """Remove one rule by id."""
        return self.transport.request_json(
            "DELETE",
            f"{self.base}/network/rules/{segment(rule_id)}",
            None,
            _idempotency_key(),
        )

    def set_network_mode(self, mode: str) -> dict[str, Any]:
        """Switch enforce, monitor, or learn mode."""
        if mode not in ("enforce", "monitor", "learn"):
            raise ValueError(f"mode must be enforce, monitor, or learn, got {mode!r}")
        return self.transport.request_json(
            "POST", f"{self.base}/network/mode", {"mode": mode}, _idempotency_key()
        )

    def validate_network(self, policy: dict[str, Any]) -> dict[str, Any]:
        """Check a candidate policy without storing it."""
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
        """Explain one request against a policy."""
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
        """Save the current bundle as a named profile."""
        return self.transport.request_json(
            "PUT",
            f"{self.base}/network/profile/{segment(name)}",
            {} if policy is None else {"policy": policy},
            _idempotency_key(),
        )

    def use_network_profile(self, name: str) -> dict[str, Any]:
        """Apply a named profile to the workspace."""
        return self.transport.request_json(
            "POST",
            f"{self.base}/network/profile/{segment(name)}/use",
            {},
            _idempotency_key(),
        )

    def network_summary(self, top: int | None = None) -> dict[str, Any]:
        """Aggregate network decision counts."""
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
        """Decision log entries with filters."""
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
        """Copy the workspace to a new name."""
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
        """Copy to every name with shared options."""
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
