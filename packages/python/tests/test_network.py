import unittest
from support import SdkTestBase
from support import Handler
import json
from enclave_sdk import Enclave


class NetworkTest(SdkTestBase):

    def test_network_summary_and_log(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        summary = ws.network_summary()
        self.assertEqual(summary["denied"], 1)
        call = Handler.records[-1]
        self.assertEqual(call["method"], "GET")
        self.assertTrue(call["path"].endswith("/network/summary"))
        log = ws.network_log(verdict="deny", since_seq=7, limit=25)
        self.assertEqual(log["next_seq"], 2)
        call = Handler.records[-1]
        self.assertEqual(call["method"], "GET")
        self.assertIn("/network/log?", call["path"])
        self.assertIn("verdict=deny", call["path"])
        self.assertIn("since_seq=7", call["path"])
        self.assertIn("limit=25", call["path"])
        ws.network_log()
        self.assertTrue(Handler.records[-1]["path"].endswith("since_seq=0&limit=100"))
        with self.assertRaises(ValueError):
            ws.network_log(verdict="maybe")

    def test_network_resource_lists_ca_stats_layers(self):
        enc = Enclave.connect(self.socket_path)
        catalog = enc.network.list_catalog()
        self.assertEqual(catalog["lists"][0]["name"], "team")
        created = enc.network.list_create("team", "a.test\n")
        self.assertEqual(created["version"], "1")
        call = Handler.records[-1]
        self.assertEqual(call["method"], "POST")
        body = json.loads(call["body"])
        self.assertEqual(body["name"], "team")
        self.assertEqual(body["text"], "a.test\n")
        self.assertEqual(enc.network.ca_show()["sha256"], "ab" * 32)
        self.assertEqual(enc.network.stats()["stats"]["queries"], 9)
        stored = enc.network.system_layer_set({"rules": []})
        self.assertEqual(stored["generation"], 1)
        call = Handler.records[-1]
        self.assertEqual(call["method"], "PUT")
        self.assertEqual(json.loads(call["body"]), {"layer": {"rules": []}})
        cleared = enc.network.system_layer_clear()
        self.assertTrue(cleared["cleared"])

    def test_network_workspace_and_global_surface(self):
        from enclave_sdk.network import allow_rule, example_bundle, workspace_bundle

        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        bundle = example_bundle()
        self.assertEqual(bundle["layers"]["workspace"]["default"], "deny")
        self.assertTrue(ws.validate_network(bundle)["valid"])
        call = Handler.records[-1]
        self.assertTrue(call["path"].endswith("/network/validate"))
        self.assertEqual(
            ws.explain_network("example.com")["decision"]["verdict"], "allow"
        )
        ws.add_network_rule(allow_rule(["example.com"]))
        self.assertTrue(Handler.records[-1]["path"].endswith("/network/rules"))
        ws.set_network_mode("monitor")
        self.assertTrue(Handler.records[-1]["path"].endswith("/network/mode"))
        ws.save_network_profile("install")
        self.assertIn("/network/profile/install", Handler.records[-1]["path"])
        ws.save_network_profile("install", bundle)
        body = json.loads(Handler.records[-1]["body"])
        self.assertIn("policy", body)
        used = ws.use_network_profile("install")
        self.assertEqual(used["generation"], 3)
        log = ws.network_log(verdict="would_deny", name="*.test", since="1h")
        self.assertEqual(log["next_seq"], 2)
        call = Handler.records[-1]
        self.assertIn("verdict=would_deny", call["path"])
        self.assertIn("since=1h", call["path"])
        self.assertEqual(enc.network.report()["total"], 5)
        self.assertEqual(enc.network.presets()["presets"][0]["name"], "none")
        blocked = enc.network.block("evil.test", reason="incident-1")
        self.assertEqual(blocked["target"], "evil.test")
        body = json.loads(Handler.records[-1]["body"])
        self.assertEqual(body["reason"], "incident-1")
        self.assertEqual(enc.network.feeds(), {"feeds": []})
        enc.network.feed_set("ads", {"url": "https://x/y", "channel": "s"})
        self.assertEqual(enc.network.ca_init()["created"], True)
        self.assertTrue(enc.network.ca_rotate()["rotated"])
        self.assertTrue(enc.network.ca_status()["provisioned"])
        self.assertEqual(enc.network.ca_attach("demo", "app")["project"], "default")
        self.assertTrue(enc.network.ca_detach("demo", "app")["detached"])
        self.assertIn("deny_default_allow", enc.network.ceiling_get())
        enc.network.ceiling_set("default", allow_domains=["**.example.com"])
        body = json.loads(Handler.records[-1]["body"])
        self.assertEqual(body["allow_domains"], ["**.example.com"])
        self.assertEqual(enc.network.project_layer_show()["generation"], 1)
        enc.network.project_layer_set("default", {"rules": []})
        self.assertTrue(enc.network.project_layer_clear()["cleared"])
        diff = enc.network.list_diff("ads", "1", "2")
        self.assertEqual(diff["added"], ["b.test"])
        rolled = enc.network.list_rollback("ads", "1")
        self.assertEqual(rolled["version"], "1")
        built = workspace_bundle([allow_rule(["a.test"], ports=[443])], mode="monitor")
        self.assertEqual(built["mode"], "monitor")
        self.assertEqual(built["layers"]["workspace"]["rules"][0]["ports"], [443])

if __name__ == "__main__":
    unittest.main()
