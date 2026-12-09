import unittest
from support import SdkTestBase
from enclave_sdk import Enclave


class ProjectsTest(SdkTestBase):

    def test_usage_and_history(self):
        enc = Enclave.connect(self.socket_path)
        usage = enc.projects.usage("acme")
        self.assertEqual(usage["running_workspaces"], 2)
        history = enc.projects.usage_history(
            "acme",
            from_ts="2026-12-07T00:00:00Z",
            granularity="hour",
        )
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].samples, 2)
        self.assertEqual(history[0].workspaces_max, 2)
        self.assertEqual(history[0].memory_bytes_avg, 200.0)


if __name__ == "__main__":
    unittest.main()
