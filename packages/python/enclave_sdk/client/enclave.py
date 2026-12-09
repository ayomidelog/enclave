"""Top-level client: connect, daemon reads, and resource handles."""


from __future__ import annotations

import json
import time

from ..connection_file import ConnectionFile, read_connection_file
from ..errors import EnclaveConnectionError, EnclaveError
from ..models import Event, PreflightCheck, SandboxInfo
from ..models import DaemonHealthReport, DoctorRepairReport, DoctorReport, StartupReport
from ._helpers import _aggregate_stats, _doctor_report, _health_report, _startup_report, _stats_collection
from .rootfs import RootfsResource
from ..remote import RemoteOptions
from ..transport import Transport, query
from typing import Any, Iterator

from ._helpers import _idempotency_key, _sandbox
from .leases import Leases
from .network import Network
from .operations import Operations
from .projects import Projects
from .sandbox import Sandbox, SandboxTemplates
from .templates import Templates

def _default_socket_path() -> str:
    """The CLI's built-in default: XDG or /run/user/<uid> for non-root
    callers, /run/enclave for root."""
    import os

    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        return f"{runtime_dir}/enclave/manager.sock"
    if os.geteuid() != 0:
        return f"/run/user/{os.geteuid()}/enclave/manager.sock"
    return "/run/enclave/manager.sock"


def _connection_file_socket(connection_file: ConnectionFile | None) -> str | None:
    """The ``enclave.toml`` socket, honouring ``connection.mode`` like the CLI."""
    if connection_file is None:
        return None
    import os

    mode = (connection_file.mode or "").strip()
    if mode and mode != "system":
        if mode == "user":
            runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
            if connection_file.socket is not None:
                return connection_file.socket
            if runtime_dir:
                return f"{runtime_dir}/enclave/manager.sock"
            return f"/run/user/{os.geteuid()}/enclave/manager.sock"
        if mode == "ephemeral":
            raise ValueError(
                "connection.mode 'ephemeral' is a daemon mode, not a "
                "connection: spawn one with SpawnedEnclave"
            )
        if mode == "remote":
            raise ValueError(
                "connection.mode 'remote' needs TLS options: pass remote instead"
            )
        if mode.startswith("ssh://"):
            raise ValueError(
                "connection.mode is an SSH tunnel, which connect() cannot "
                "dial: open the tunnel and pass its socket_path"
            )
        raise ValueError(
            "connection.mode must be one of system, user, ephemeral, "
            f"remote, or ssh://destination, got {mode!r}"
        )
    return connection_file.socket


class Enclave:
    """Entry point: connect, top-level resources, daemon reads."""
    def __init__(self, transport: Transport):
        self.transport = transport
        self.operations = Operations(transport)
        self.leases = Leases(transport)
        self.templates = Templates(transport)
        self.sandbox_templates = SandboxTemplates(transport)
        self.network = Network(transport)
        self.projects = Projects(transport)

    @classmethod
    def connect(
        cls,
        socket_path: str | None = None,
        timeout: float = 300.0,
        client_name: str | None = None,
        project: str | None = None,
        remote: RemoteOptions | None = None,
    ) -> "Enclave":
        """Connect over a socket path, TLS address, or spawned ephemeral daemon."""
        import os

        if socket_path is not None and remote is not None:
            raise ValueError("connect takes either socket_path or remote, not both")
        connection_file = read_connection_file()
        file_socket = _connection_file_socket(connection_file)
        path = (
            socket_path
            or os.environ.get("ENCLAVE_SOCKET")
            or file_socket
            or _default_socket_path()
        )
        resolved_project = (
            project
            or os.environ.get("ENCLAVE_PROJECT")
            or (connection_file.project if connection_file is not None else None)
        )
        transport = Transport(
            path,
            timeout=timeout,
            client_name=client_name or "enclave-sdk-python/0.1.0",
            project=resolved_project,
            tls=remote,
            token=remote.token if remote is not None else None,
        )
        enclave = cls(transport)
        enclave.info()
        return enclave

    def info(self) -> dict[str, Any]:
        """Daemon version, protocol range, and capabilities."""
        return self.transport.request_json("GET", "/v1/daemon")

    def capabilities(self) -> dict[str, Any]:
        """The daemon's advertised capability set (capability discovery)."""
        return self.info().get("capabilities", {})

    def stop_daemon(self) -> dict[str, Any]:
        """Ask the daemon to shut down; resolves once it acknowledges."""
        return self.transport.request_json("POST", "/v1/daemon/stop", {})

    def drain_daemon(
        self, timeout_ms: int = 30_000, cancel: bool = False
    ) -> dict[str, Any]:
        """Begin draining: reject new work and wait out in-flight operations."""
        return self.transport.request_json(
            "POST",
            "/v1/daemon/drain",
            {"timeout_ms": timeout_ms, "cancel": cancel},
        )

    def set_log_level(self, filter: str) -> dict[str, Any]:
        """Change the daemon's log filter (tracing EnvFilter syntax)."""
        return self.transport.request_json(
            "POST", "/v1/daemon/log-level", {"filter": filter}
        )

    def startup_report(self) -> StartupReport:
        """The report of what startup reconciliation did and left degraded."""
        return _startup_report(
            self.transport.request_json("GET", "/v1/daemon/startup-report")
        )

    def doctor(self, repair: bool = False) -> DoctorReport | DoctorRepairReport:
        """Daemon diagnostics; with `repair=True`, island-cleanup repair runs."""
        return _doctor_report(
            self.transport.request_json("POST", "/v1/doctor", {"repair": repair})
        )

    def rootfs(self, state_dir: str | None = None) -> RootfsResource:
        """Local rootfs-cache maintenance (`fetch`/`import`/`export`)."""
        return RootfsResource(state_dir)

    @classmethod
    def ensure_daemon(
        cls,
        socket_path: str | None = None,
        timeout: float = 300.0,
        client_name: str | None = None,
        project: str | None = None,
        remote: RemoteOptions | None = None,
        binary: str | None = None,
        sudo: bool | None = None,
        state_dir: str | None = None,
        pid_file: str | None = None,
        wait_secs: int = 20,
    ) -> "Enclave":
        """Connect, spawning the daemon first when nothing answers.

        The SDK equivalent of the CLI's implicit daemon start: only the
        initial spawn shells out (`enclave daemon start`); requests after
        that go through the transport like any other connection.
        """
        import os
        import subprocess

        try:
            return cls.connect(
                socket_path=socket_path,
                timeout=timeout,
                client_name=client_name,
                project=project,
                remote=remote,
            )
        except EnclaveConnectionError:
            pass
        path = socket_path or os.environ.get("ENCLAVE_SOCKET") or _default_socket_path()
        exe = binary or os.environ.get("ENCLAVE_BIN") or "enclave"
        args = ["--socket", path, "daemon", "start"]
        if state_dir is not None:
            args += ["--state-dir", state_dir]
        if pid_file is not None:
            args += ["--pid-file", pid_file]
        args += ["--wait-secs", str(wait_secs)]
        use_sudo = sudo if sudo is not None else not (hasattr(os, "geteuid") and os.geteuid() == 0)
        command = ["sudo", "-E", exe, *args] if use_sudo else [exe, *args]
        subprocess.run(command, check=True, env=dict(os.environ))
        return cls.connect(
            socket_path=socket_path,
            timeout=timeout,
            client_name=client_name,
            project=project,
            remote=remote,
        )

    def wait_ready(self, timeout: float = 30.0) -> None:
        """Block until the daemon answers, or raise on timeout."""
        import time

        started = time.monotonic()
        while True:
            try:
                self.transport.request_json("GET", "/v1/daemon/wait-ready?timeout_ms=1000")
                return
            except EnclaveError as error:
                # OPERATION_TIMEOUT is the daemon's 1s wait expiring: keep
                # polling until our deadline instead of surfacing it.
                if error.code != "OPERATION_TIMEOUT":
                    raise
            except EnclaveConnectionError:
                pass
            if time.monotonic() - started >= timeout:
                raise EnclaveConnectionError(
                    self.transport.socket_path,
                    TimeoutError(f"daemon did not become ready within {timeout} s"),
                )
            time.sleep(0.1)

    def health(self) -> DaemonHealthReport:
        """Daemon health checks and active-operation detail."""
        return _health_report(self.transport.request_json("GET", "/v1/daemon/health"))

    def stats(self, detail: bool = False) -> AggregateStats | StatsCollection:
        """Aggregate snapshot of visible running workspaces.

        With `detail=True`, returns the full per-workspace collection.
        """
        if detail:
            return _stats_collection(
                self.transport.request_json("GET", "/v1/stats?detail=full")
            )
        return _aggregate_stats(self.transport.request_json("GET", "/v1/stats"))

    def shutdown_project(
        self,
        mode: str = "stop",
        timeout_ms: int = 60_000,
        wait: bool = True,
        wait_for_leases_ms: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Shut a project down to the requested scope."""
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
        """Host capability checks with an overall verdict."""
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
        """List every sandbox on the daemon."""
        return [
            _sandbox(item)
            for item in self.transport.request_json("GET", "/v1/sandboxes")
        ]

    def sandbox(self, name: str) -> "Sandbox":
        """A handle for the named sandbox."""
        return Sandbox(self.transport, name)

    def events(
        self,
        since: int | None = None,
        sandbox: str | None = None,
        workspace: str | None = None,
        event_type: str | None = None,
    ) -> Iterator[Event]:
        """Iterate server-sent events, optionally filtered and resumed."""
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
