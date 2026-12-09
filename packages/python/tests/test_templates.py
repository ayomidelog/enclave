import unittest
from support import SdkTestBase
from support import Handler
from enclave_sdk import Enclave


class TemplatesTest(SdkTestBase):

    def test_template_get(self):
        enc = Enclave.connect(self.socket_path)
        template = enc.templates.get("node", "1")
        self.assertEqual(template["name"], "node")
        call = Handler.records[-1]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["path"], "/v1/templates/node/1")

if __name__ == "__main__":
    unittest.main()
