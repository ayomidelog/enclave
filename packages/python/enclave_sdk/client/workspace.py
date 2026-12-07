from __future__ import annotations

import base64
import json

from ..exec_stream import ExecStream
from ..frame_stream import FrameStream
from ..models import EnsureResult, ExecResult, WorkspaceInfo
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _changes, _error_from, _idempotency_key, _without_none, _workspace
from .files import Files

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
