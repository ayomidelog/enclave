import unittest
from support import SdkTestBase
from support import Handler
import json
from enclave_sdk import Enclave


class LeasesTest(SdkTestBase):

    def test_leases_and_templates(self):
        enc = Enclave.connect(self.socket_path)
        self.assertEqual(enc.stats()["count"], 2)
        lease = enc.leases.acquire(
            target={"sandbox": "demo"}, holder="test", ttl_ms=5000
        )
        self.assertEqual(lease.lease_id, "lease-1")
        self.assertEqual(lease.target.sandbox, "demo")
        self.assertEqual(lease.on_release.workspaces, "keep")
        self.assertEqual(enc.leases.list()[0].lease_id, "lease-1")
        enc.leases.release("lease-1")
        template = enc.templates.build("demo", "app", "node")
        self.assertEqual(template["name"], "node")
        self.assertEqual(enc.templates.list()[0]["version"], "1")
        enc.templates.instantiate("node", "1", "demo", "app-copy")
        enc.templates.remove("node", "1")
        self.assertEqual(enc.templates.list(scope="user")[0]["version"], "1")
        built = enc.templates.build_file("demo", '[template]\nname="node"')
        self.assertEqual(built["version"], "2")
        exported = enc.templates.export_template("node", "1", "/tmp/node.tgz")
        self.assertEqual(exported["archive"], "/tmp/node.tgz")
        imported = enc.templates.import_template("/tmp/node.tgz")
        self.assertEqual(imported["name"], "node")
        fetched = enc.templates.fetch(url="https://x/node.tgz")
        self.assertEqual(fetched["version"], "3")
        enc.templates.fetch(git="https://x/node.git", rev="main", digest="sha256:ab")
        bodies = [
            json.loads(call["body"])
            for call in Handler.records
            if call["path"] == "/v1/templates/fetch"
        ]
        self.assertEqual(bodies[0]["url"], "https://x/node.tgz")
        self.assertEqual(bodies[1]["digest"], "sha256:ab")

    def test_bound_lease_acquires_and_releases(self):
        from enclave_sdk import BoundLease

        enc = Enclave.connect(self.socket_path)
        lease = enc.leases.acquire_bound(target={"sandbox": "demo"})
        self.assertIsInstance(lease, BoundLease)
        self.assertEqual(lease.lease_id, "lease-1")
        self.assertEqual(lease.release().lease_id, "lease-1")

if __name__ == "__main__":
    unittest.main()
