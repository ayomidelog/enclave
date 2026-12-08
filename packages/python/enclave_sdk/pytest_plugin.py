"""pytest plugin with ephemeral Enclave fixtures and capability markers.

Wiring (setuptools entry-points, ``pytest11``)::

    [project.entry-points.pytest11]
    enclave = "enclave_sdk.pytest_plugin"

Usage::

    import pytest

    @pytest.mark.requires_capability("network_policy")
    def test_isolated(enclave_workspace):
        result = enclave_workspace.exec(["my-app", "--check"])
        assert result.exit_code == 0
"""

from __future__ import annotations

from typing import Any

try:
    import pytest
except ImportError:
    pytest = None  # type: ignore[assignment]

from .spawn import SpawnedEnclave

MARKER = "requires_capability"


def capability_supported(info: dict[str, Any] | None, capability: str) -> bool:
    capabilities = (info or {}).get("capabilities") or {}
    return bool(capabilities.get(capability))


def pytest_addoption(parser: Any) -> None:
    group = parser.getgroup("enclave")
    group.addoption("--enclave-binary", default=None, help="enclave binary under test")
    group.addoption(
        "--enclave-no-sudo",
        action="store_true",
        default=False,
        help="do not wrap the daemon binary in sudo",
    )
    group.addoption(
        "--enclave-prefix", default="enclave-pytest-", help="ephemeral state dir prefix"
    )
    group.addoption(
        "--enclave-sandbox", default="pytest", help="sandbox name for test workspaces"
    )
    group.addoption(
        "--enclave-keep-on-failure",
        action="store_true",
        default=False,
        help="leave the ephemeral daemon behind instead of disposing it",
    )


def pytest_configure(config: Any) -> None:
    config.addinivalue_line(
        "markers",
        f"{MARKER}(name): skip unless the daemon reports the named capability",
    )


def pytest_runtest_setup(item: Any) -> None:
    marker = item.get_closest_marker(MARKER)
    if marker is None:
        return
    capability = marker.args[0] if marker.args else None
    if not capability:
        return
    daemon = item._request.getfixturevalue("enclave_daemon")
    if not capability_supported(daemon.enclave.info(), capability):
        pytest.skip(f"enclave daemon lacks capability: {capability}")


if pytest is not None:

    @pytest.fixture(scope="session")
    def enclave_daemon(request: Any) -> Any:
        spawned = SpawnedEnclave.spawn(
            binary=request.config.getoption("--enclave-binary"),
            sudo=not request.config.getoption("--enclave-no-sudo"),
            prefix=request.config.getoption("--enclave-prefix"),
        )
        yield spawned
        if request.config.getoption("--enclave-keep-on-failure"):
            print(f"\nenclave daemon kept at {spawned.root}; socket {spawned.socket_path}")
        else:
            spawned.dispose()

    @pytest.fixture
    def enclave_workspace(request: Any, enclave_daemon: SpawnedEnclave) -> Any:
        import uuid

        sandbox_name = request.config.getoption("--enclave-sandbox")
        sandbox = enclave_daemon.enclave.sandbox(sandbox_name)
        sandbox.ensure()
        workspace = sandbox.workspace(f"test-{uuid.uuid4().hex[:8]}")
        workspace.ensure()
        yield workspace
        try:
            workspace.delete()
        except Exception:
            pass
