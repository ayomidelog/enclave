"""Typed-return converters, sandbox exec-setup, files archive, rootfs local ops."""

import os
import tempfile
import unittest

from enclave_sdk.client._helpers import (
    _aggregate_stats,
    _doctor_report,
    _health_report,
    _setup_result,
    _startup_report,
    _workspace_stats,
)
from enclave_sdk.client.files import Files
from enclave_sdk.client.rootfs import RootfsResource
from enclave_sdk.client.sandbox import Sandbox
from enclave_sdk.models import DoctorRepairReport, DoctorReport


class TypedConvertersTest(unittest.TestCase):
    def test_workspace_stats(self):
        report = _workspace_stats(
            {
                "id": "app-1",
                "sandbox_id": "sb-1",
                "name": "app",
                "status": "running",
                "pid": 42,
                "cpu": {"usage_usec": 5, "percent": None, "limit_percent": None, "throttled_usec": None},
                "memory": {"current_bytes": 10},
                "disk": {},
                "pids": {"process_count": 3, "task_count": None, "limit": None},
                "io": {},
                "network": {},
                "lifecycle": {"state": "running", "keep_running": True},
            }
        )
        self.assertEqual(report.cpu.usage_usec, 5)
        self.assertEqual(report.pids.process_count, 3)
        self.assertTrue(report.lifecycle.keep_running)

    def test_aggregate_and_health(self):
        agg = _aggregate_stats(
            {"at": "t", "count": 1, "running": 1, "paused": 0, "items": [], "missing": []}
        )
        self.assertEqual(agg.count, 1)
        health = _health_report(
            {
                "state": "ready",
                "checks": [{"name": "socket", "status": "pass"}],
                "queues": {"control": {"depth": 0, "capacity": 6, "oldest_ms": None}},
                "active_operations": [],
                "last_progress_at": None,
                "wedge_detector": {"threshold_ms": 1800000, "stalled": False},
                "state_dir": "/s",
                "socket_path": "/s.sock",
            }
        )
        self.assertEqual(health.state, "ready")
        self.assertEqual(health.checks[0].data["name"], "socket")
        self.assertEqual(health.queues["control"].capacity, 6)

    def test_doctor_shapes(self):
        plain = _doctor_report({"status": "ok", "checks": [{"name": "x", "status": "ok", "detail": "d"}]})
        self.assertIsInstance(plain, DoctorReport)
        repaired = _doctor_report(
            {
                "registry": {"added_sandboxes": 1},
                "unmounted_stale_mounts": 2,
                "foreign_stale_mounts": [],
                "reconciled_workspace_mounts": 0,
                "reconciled_runtime_records": 0,
                "removed_stale_workspace_cgroups": 0,
                "removed_stale_firewall_rules": 0,
                "stopped_idle_workspaces": 0,
                "pruned_cleanup_entries": 0,
                "daemon_state_consistent": True,
            }
        )
        self.assertIsInstance(repaired, DoctorRepairReport)
        self.assertEqual(repaired.registry.added_sandboxes, 1)

    def test_startup_and_setup(self):
        report = _startup_report(
            {"previous_exit_clean": True, "journals_closed": 3, "repairs": {"stopped_idle_workspaces": 1}}
        )
        self.assertEqual(report.journals_closed, 3)
        self.assertEqual(report.repairs.stopped_idle_workspaces, 1)
        result = _setup_result({"exit_code": 0, "stdout": "ok", "stderr": "", "cached": True})
        self.assertTrue(result.cached)


class _StubTransport:
    def __init__(self):
        self.calls = []

    def request_json(self, method, path, body=None, idempotency_key=None):
        self.calls.append((method, path, body))
        return {"exit_code": 0, "stdout": "ok", "stderr": "", "cached": False}

    def raw(self, method, path):
        self.calls.append((method, path, None))
        return 200, b"TARBYTES"


class ExecSetupAndArchiveTest(unittest.TestCase):
    def test_sandbox_exec_setup_posts_fields(self):
        transport = _StubTransport()
        sandbox = Sandbox(transport, "sb")
        result = sandbox.exec_setup(
            "apt-get update", cache_setup=True, setup_commands=["apt-get update"], setup_index=0
        )
        self.assertEqual(result.exit_code, 0)
        method, path, body = transport.calls[0]
        self.assertEqual(method, "POST")
        self.assertTrue(path.endswith("/exec-setup"))
        self.assertEqual(body["command"], "apt-get update")
        self.assertTrue(body["cache_setup"])
        self.assertEqual(body["setup_index"], 0)

    def test_files_read_archive_uses_archive_param(self):
        transport = _StubTransport()
        files = Files(transport, "sb", "app")
        self.assertEqual(files.read_archive("/data"), b"TARBYTES")
        method, path, _ = transport.calls[0]
        self.assertIn("archive=tar.gz", path)


class RootfsTest(unittest.TestCase):
    def test_export_import_fetch_roundtrip(self):
        with tempfile.TemporaryDirectory() as root:
            state = os.path.join(root, "state")
            cache = os.path.join(state, "sandboxes", "rootfs-cache", "bookworm")
            for required in ("bin", "etc", "usr"):
                os.makedirs(os.path.join(cache, required))
            with open(os.path.join(cache, "etc", "marker"), "w") as fh:
                fh.write("hello-rootfs")
            with open(os.path.join(state, "sandboxes", "rootfs-cache", "index.json"), "w") as fh:
                fh.write("{}")

            resource = RootfsResource(state)
            archive = os.path.join(root, "bookworm.tar.gz")
            exported = resource.export(archive, suite="bookworm")
            self.assertEqual(exported.cache, "bookworm")

            other_state = os.path.join(root, "state2")
            other = RootfsResource(other_state)
            imported = other.import_archive(archive, suite="bookworm")
            self.assertEqual(imported.action, "import")
            marker = os.path.join(
                other_state, "sandboxes", "rootfs-cache", "bookworm", "etc", "marker"
            )
            with open(marker) as fh:
                self.assertEqual(fh.read(), "hello-rootfs")

            fetched = other.fetch(
                f"file://{archive}", suite="other", state_dir=other_state
            )
            self.assertEqual(fetched.action, "fetch")


if __name__ == "__main__":
    unittest.main()
