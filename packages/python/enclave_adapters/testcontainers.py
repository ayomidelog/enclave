"""A Testcontainers-style wrapper over one Enclave workspace.

``EnclaveContainer`` follows the ``GenericContainer`` shape (builder options,
``start``/``stop``, ``exec``, context-manager use) with an Enclave workspace
underneath instead of a Docker container. Anything Testcontainers-specific
with no Enclave equivalent (image pulls, Docker networks, wait strategies
beyond exec readiness) is deliberately absent.
"""

from __future__ import annotations

from typing import Any, Protocol


class WorkspaceLike(Protocol):
    def ensure(self, **kwargs: Any) -> Any: ...
    def delete(self) -> Any: ...
    def start(self) -> Any: ...
    def exec(self, argv: list[str], **kwargs: Any) -> Any: ...


class SandboxLike(Protocol):
    def ensure(self, **kwargs: Any) -> Any: ...
    def workspace(self, name: str) -> WorkspaceLike: ...


class EnclaveLike(Protocol):
    def sandbox(self, name: str) -> SandboxLike: ...


class EnclaveContainer:
    def __init__(
        self,
        enclave: EnclaveLike,
        sandbox: str = "testcontainers",
        workspace: str = "container",
        suite: str = "bookworm",
    ):
        self._enclave = enclave
        self._sandbox_name = sandbox
        self._workspace_name = workspace
        self._suite = suite
        self._env: dict[str, str] = {}
        self._ports: list[str] = []
        self._command: list[str] | None = None
        self._memory_mb: int | None = None
        self._workspace: WorkspaceLike | None = None

    def with_env(self, key: str, value: str) -> "EnclaveContainer":
        self._env[key] = value
        return self

    def with_exposed_ports(self, *ports: int | str) -> "EnclaveContainer":
        self._ports.extend(str(port) for port in ports)
        return self

    def with_command(self, *argv: str) -> "EnclaveContainer":
        self._command = list(argv)
        return self

    def with_memory_mb(self, memory_mb: int) -> "EnclaveContainer":
        self._memory_mb = memory_mb
        return self

    @property
    def workspace(self) -> WorkspaceLike:
        if self._workspace is None:
            raise RuntimeError("container is not started")
        return self._workspace

    def start(self) -> "EnclaveContainer":
        """Ensure the sandbox and workspace, then run the optional command."""
        sandbox = self._enclave.sandbox(self._sandbox_name)
        sandbox.ensure(suite=self._suite)
        workspace = sandbox.workspace(self._workspace_name)
        ensure_kwargs: dict[str, Any] = {}
        if self._ports:
            ensure_kwargs["ports"] = list(self._ports)
        if self._memory_mb is not None:
            ensure_kwargs["memory_mb"] = self._memory_mb
        workspace.ensure(**ensure_kwargs)
        self._workspace = workspace
        if self._command is not None:
            workspace.exec(self._command, env=dict(self._env) or None)
        return self

    def exec(self, argv: list[str], **kwargs: Any) -> Any:
        kwargs.setdefault("env", dict(self._env) or None)
        return self.workspace.exec(argv, **kwargs)

    def stop(self) -> None:
        if self._workspace is not None:
            self._workspace.delete()
            self._workspace = None

    def __enter__(self) -> "EnclaveContainer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
