import unittest
from support import SdkTestBase
from enclave_sdk import Enclave


class OperationsTest(SdkTestBase):

    def test_operations_can_be_cancelled(self):
        enc = Enclave.connect(self.socket_path)
        operation = enc.operations.cancel("op-1")
        self.assertEqual(operation.operation_id, "op-1")
        self.assertEqual(operation.state, "cancelled")

    def test_wait_for_reports_progress_until_done(self):
        calls = []
        enc = Enclave.connect(self.socket_path)
        real_get = enc.operations.get

        def staged(operation_id):
            import dataclasses

            calls.append(1)
            done = len(calls) >= 3
            return dataclasses.replace(
                real_get(operation_id),
                state="succeeded" if done else "running",
                phases=[{"name": "a", "ms": 1}]
                + ([{"name": "b", "ms": 1}] if done else []),
            )

        enc.operations.get = staged
        try:
            seen = []
            operation = enc.operations.wait_for(
                "op-1", timeout=5.0, poll_interval=0.005,
                on_progress=lambda op: seen.append(len(op.phases)),
            )
        finally:
            enc.operations.get = real_get
        self.assertEqual(operation.state, "succeeded")
        self.assertEqual(seen, [1, 2])

if __name__ == "__main__":
    unittest.main()
