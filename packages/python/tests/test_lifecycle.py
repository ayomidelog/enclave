import unittest
from support import SdkTestBase
from support import Handler
import json
from enclave_sdk import Enclave


class LifecycleTest(SdkTestBase):

    def test_connect_and_ensure(self):
        enc = Enclave.connect(self.socket_path)
        sandbox = enc.sandbox("demo")
        ensured = sandbox.ensure(suite="bookworm")
        self.assertEqual(ensured.value.name, "demo")
        self.assertTrue(ensured.changed)
        workspace = sandbox.workspace("app").ensure(memory_mb=256)
        self.assertEqual(workspace.value.status, "running")

    def test_sandbox_ensure_sends_plugin_bootstrap_fields(self):
        import json

        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").ensure(
            bootstrap_method="plugin:bootstrap-oci", image="alpine:3.19", suite="oci"
        )
        record = next(
            record
            for record in Handler.records
            if str(record["path"]) == "/v1/sandboxes/demo"
        )
        payload = json.loads(record["body"].decode())
        self.assertEqual(payload["bootstrap_method"], "plugin:bootstrap-oci")
        self.assertEqual(payload["image"], "alpine:3.19")
        self.assertEqual(payload["suite"], "oci")

    def test_shared_project_header(self):
        enclave = Enclave.connect(socket_path=self.socket_path, project="alpha")
        self.assertEqual(enclave.transport.project, "alpha")
        self.assertEqual(Handler.records[0]["project"], "alpha")

    def test_wait_ready(self):
        enc = Enclave.connect(self.socket_path)
        self.assertIsNone(enc.wait_ready(timeout=5.0))

    def test_shutdown_project_sends_mode_timeout_and_wait(self):
        enc = Enclave.connect(self.socket_path)
        result = enc.shutdown_project(mode="pause", wait_for_leases_ms=1000)
        self.assertEqual(result["remaining"], [])
        call = next(
            record
            for record in Handler.records
            if record["path"] == "/v1/project/shutdown"
        )
        self.assertEqual(
            json.loads(call["body"]),
            {
                "mode": "pause",
                "timeout_ms": 60_000,
                "wait": True,
                "wait_for_leases_ms": 1000,
            },
        )

    def test_deletes_wait_for_leases_only_when_asked(self):
        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").delete()
        self.assertEqual(Handler.records[-1]["body"], b"")
        enc.sandbox("demo").workspace("app").delete(wait_for_leases_ms=500)
        self.assertEqual(
            json.loads(Handler.records[-1]["body"]),
            {"wait_for_leases_ms": 500},
        )

    def test_sandbox_services(self):
        enc = Enclave.connect(self.socket_path)
        services = enc.sandbox("demo").services()
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].service_name, "db.demo.enclave")
        self.assertEqual(services[0].bridge_ip, "10.200.0.61")

    def test_sandbox_mesh_links(self):
        enc = Enclave.connect(self.socket_path)
        box = enc.sandbox("demo")
        self.assertEqual(box.mesh_links(), [])
        added = box.mesh_add("a", "b", 5432)
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0].to_workspace, "b")
        self.assertEqual(box.mesh_remove("a", "b", 5432), [])


if __name__ == "__main__":
    unittest.main()
