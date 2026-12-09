from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SshOptions:
    """How to reach a remote daemon over SSH."""

    destination: str
    remote_socket: str
    port: int | None = None
    identity_file: str | None = None
    ssh_options: tuple[str, ...] = ()
    timeout: float = 30.0
    ssh_binary: str = "ssh"


@dataclass(frozen=True)
class SshUrl:
    destination: str
    port: int | None = None
    remote_socket: str | None = None


def split_host_port(destination: str) -> tuple[str, int | None]:
    """Split an optional :port suffix off an SSH destination.

    Anything that is not plainly host:port or [v6]:port passes through for
    ssh to parse.
    """
    if destination.startswith("["):
        close = destination.find("]")
        if close == -1:
            return destination, None
        tail = destination[close + 1 :]
        if not tail.startswith(":") or len(tail) == 1:
            return destination, None
        body = tail[1:]
        if not body.isdigit() or int(body) > 65535:
            return destination, None
        return destination[: close + 1], int(body)
    head, colon, tail = destination.rpartition(":")
    if not colon or not head or not tail.isdigit():
        return destination, None
    if int(tail) > 65535:
        return destination, None
    return head, int(tail)


def parse_ssh_url(url: str) -> SshUrl:
    """Parse ssh://[user@]host[:port][/remote/socket]."""
    if not url.startswith("ssh://"):
        raise ValueError(f"an SSH connection URL starts with ssh://, got {url!r}")
    rest = url[len("ssh://") :]
    head, slash, path = rest.partition("/")
    if not head.strip():
        raise ValueError("ssh:// must name a destination")
    destination, port = split_host_port(head)
    return SshUrl(
        destination=destination,
        port=port,
        remote_socket=f"/{path}" if slash and path else None,
    )


def ssh_from_env() -> SshOptions | None:
    """Read the tunnel from ENCLAVE_SSH and ENCLAVE_SSH_SOCKET."""
    destination = (os.environ.get("ENCLAVE_SSH") or "").strip()
    if not destination:
        return None
    remote_socket = os.environ.get("ENCLAVE_SSH_SOCKET")
    if not remote_socket:
        raise ValueError("ENCLAVE_SSH needs ENCLAVE_SSH_SOCKET")
    identity = os.environ.get("ENCLAVE_SSH_IDENTITY") or None
    host, port = split_host_port(destination)
    return SshOptions(
        destination=host, remote_socket=remote_socket, port=port, identity_file=identity
    )


def ssh_args(options: SshOptions, forward: str) -> list[str]:
    """Build the ssh command line for a tunnel."""
    args = [
        "-nNT",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-L",
        forward,
    ]
    if options.port is not None:
        args.extend(["-p", str(options.port)])
    if options.identity_file is not None:
        args.extend(["-i", options.identity_file])
    for opt in options.ssh_options:
        args.extend(["-o", opt])
    args.append(options.destination)
    return args


def _stderr_tail(stderr: str) -> str:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return f": {lines[-1]}" if lines else ""


class SshTunnel:
    """A live SSH tunnel forwarding a remote daemon socket.

    Establish one tunnel and share its path across requests, then close it:

        with SshTunnel.establish(options) as tunnel:
            enclave = Enclave.connect(socket_path=tunnel.path)
    """

    def __init__(self, child: subprocess.Popen, directory: str, local: str, destination: str):
        self._child = child
        self._directory = directory
        self._local = local
        self._destination = destination
        self._closed = False

    @classmethod
    def establish(cls, options: SshOptions) -> "SshTunnel":
        if not options.destination.strip():
            raise ValueError("an SSH destination is required")
        if not options.remote_socket:
            raise ValueError("an SSH remote socket path is required")
        directory = tempfile.mkdtemp(prefix="enclave-ssh-")
        os.chmod(directory, 0o700)
        local = os.path.join(directory, "manager.sock")
        forward = f"{local}:{options.remote_socket}"
        try:
            child = subprocess.Popen(
                [options.ssh_binary, *ssh_args(options, forward)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
        except OSError as error:
            shutil.rmtree(directory, ignore_errors=True)
            raise ValueError(
                f"SSH tunnel to {options.destination} failed: failed to start ssh: {error}"
            ) from error
        tunnel = cls(child, directory, local, options.destination)
        try:
            tunnel._wait_ready(options.timeout)
        except BaseException:
            tunnel.close()
            raise
        return tunnel

    @property
    def path(self) -> str:
        """The local path the remote socket is forwarded to."""
        return self._local

    def close(self) -> None:
        """Kill the ssh child and remove the forwarded socket."""
        if self._closed:
            return
        self._closed = True
        self._child.kill()
        self._child.wait()
        if self._child.stderr is not None:
            self._child.stderr.close()
        shutil.rmtree(self._directory, ignore_errors=True)

    def __enter__(self) -> "SshTunnel":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(self._local)
            except OSError:
                pass
            else:
                return
            finally:
                probe.close()
            if self._child.poll() is not None:
                stderr = self._read_stderr()
                raise ValueError(
                    f"SSH tunnel to {self._destination} failed: "
                    f"ssh exited with {self._child.returncode} before the forward was ready"
                    f"{_stderr_tail(stderr)}"
                )
            if time.monotonic() >= deadline:
                self._child.kill()
                stderr = self._read_stderr()
                raise ValueError(
                    f"SSH tunnel to {self._destination} failed: "
                    f"the forwarded socket did not appear within {timeout:g}s"
                    f"{_stderr_tail(stderr)}"
                )
            time.sleep(0.05)

    def _read_stderr(self) -> str:
        if self._child.stderr is None:
            return ""
        # The child has exited or is being torn down; drain what it said.
        try:
            _, output = self._child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            return ""
        return output or ""
