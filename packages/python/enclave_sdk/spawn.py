from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any

from .client import Enclave
from .errors import EnclaveConnectionError


class SpawnedEnclave:
    """An ephemeral daemon plus a client for it. Dispose to stop and remove it."""

    def __init__(
        self,
        enclave: Enclave,
        socket_path: str,
        state_dir: str,
        root: str,
        command: list[str],
        env: dict[str, str] | None,
    ) -> None:
        self.enclave = enclave
        self.socket_path = socket_path
        self.state_dir = state_dir
        self.root = root
        self._command = command
        self._env = env
        self._disposed = False

    @classmethod
    def spawn(
        cls,
        binary: str | None = None,
        sudo: bool = True,
        prefix: str = "enclave-spawn-",
        timeout: float = 30.0,
        project: str | None = None,
        client_name: str | None = None,
        env: dict[str, str] | None = None,
    ) -> "SpawnedEnclave":
        root = tempfile.mkdtemp(prefix=prefix)
        state_dir = os.path.join(root, "state")
        socket_path = os.path.join(root, "manager.sock")
        pid_file = os.path.join(root, "manager.pid")
        resolved = binary or os.environ.get("ENCLAVE_BIN") or "enclave"
        command = [resolved] if not sudo else ["sudo", "-E", resolved]
        environment = dict(os.environ)
        if env:
            environment.update(env)
        wait_secs = max(1, int(timeout + 0.999))
        try:
            subprocess.run(
                command
                + [
                    "--socket",
                    socket_path,
                    "daemon",
                    "start",
                    "--state-dir",
                    state_dir,
                    "--pid-file",
                    pid_file,
                    "--ephemeral",
                    "--wait-secs",
                    str(wait_secs),
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            shutil.rmtree(root, ignore_errors=True)
            raise EnclaveConnectionError(
                f"failed to start an ephemeral daemon: {_message(error)}"
            ) from error
        try:
            enclave = Enclave.connect(
                socket_path=socket_path, project=project, client_name=client_name
            )
        except Exception:
            subprocess.run(
                command + ["--socket", socket_path, "daemon", "stop"],
                env=environment,
                capture_output=True,
            )
            shutil.rmtree(root, ignore_errors=True)
            raise
        return cls(enclave, socket_path, state_dir, root, command, environment)

    def dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        subprocess.run(
            self._command + ["--socket", self.socket_path, "daemon", "stop"],
            env=self._env,
            capture_output=True,
        )
        _wait_for_exit(os.path.join(self.root, "manager.pid"), 30.0)
        shutil.rmtree(self.root, ignore_errors=True)

    def close(self) -> None:
        self.dispose()

    def __enter__(self) -> "SpawnedEnclave":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.dispose()


def _wait_for_exit(pid_file: str, timeout: float) -> None:
    import time

    started = time.monotonic()
    while True:
        try:
            with open(pid_file, encoding="utf-8") as handle:
                pid = int(handle.read().strip())
        except (OSError, ValueError):
            return
        try:
            os.kill(pid, 0)
        except OSError:
            return
        if time.monotonic() - started >= timeout:
            raise EnclaveConnectionError(
                pid_file,
                TimeoutError(f"daemon {pid} did not exit within {timeout} s"),
            )
        time.sleep(0.1)


def _message(error: BaseException) -> str:
    stderr = getattr(error, "stderr", "") or ""
    lines = str(stderr).strip().splitlines()
    if lines:
        return " ".join(lines[-3:])
    return str(error)
