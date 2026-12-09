import unittest
from support import SdkTestBase
from support import Handler
import json
from enclave_sdk import Enclave


class CloneTest(SdkTestBase):

    def test_clone_with_full_options(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        result = ws.clone(
            "app-copy",
            from_snapshot="snap-1",
            quiesce=True,
            limits={"memory_mb": 512},
        )
        self.assertEqual(result["name"], "app-copy")
        call = Handler.records[-1]
        self.assertEqual(call["method"], "POST")
        self.assertTrue(call["path"].endswith("/workspaces/app/clone"))
        self.assertEqual(
            json.loads(call["body"]),
            {
                "as": "app-copy",
                "from_snapshot": "snap-1",
                "quiesce": True,
                "limits": {"memory_mb": 512},
            },
        )

    def test_clone_defaults_omit_none_values(self):
        enc = Enclave.connect(self.socket_path)
        result = enc.sandbox("demo").workspace("app").clone("plain-copy")
        self.assertEqual(result["name"], "plain-copy")
        self.assertEqual(
            json.loads(Handler.records[-1]["body"]),
            {"as": "plain-copy", "quiesce": False},
        )

    def test_clone_many_posts_names(self):
        enc = Enclave.connect(self.socket_path)
        result = enc.sandbox("demo").workspace("app").clone_many(
            ["copy-a", "copy-b"], keep_partial=True
        )
        self.assertEqual([item["name"] for item in result], ["copy-a", "copy-b"])
        call = Handler.records[-1]
        self.assertEqual(call["method"], "POST")
        self.assertTrue(call["path"].endswith("/workspaces/app/clone"))
        body = json.loads(call["body"])
        self.assertEqual(body["names"], ["copy-a", "copy-b"])
        self.assertEqual(body["keep_partial"], True)
        self.assertNotIn("from_snapshot", body)
        self.assertNotIn("limits", body)

if __name__ == "__main__":
    unittest.main()
