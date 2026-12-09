import unittest
from support import SdkTestBase
from support import Handler
import json
from enclave_sdk import Enclave
from enclave_sdk import EnclaveError


class ClientTest(SdkTestBase):

    def test_errors_are_typed(self):
        enc = Enclave.connect(self.socket_path)
        with self.assertRaises(EnclaveError) as caught:
            enc.sandbox("missing").get()
        self.assertEqual(caught.exception.code, "PATH_NOT_FOUND")

    def test_explicit_idempotency_keys_reach_the_header(self):
        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").ensure(idempotency_key="key-1")
        explicit = Handler.records[-1]
        self.assertEqual(explicit["idempotency_key"], "key-1")
        self.assertNotIn("idempotency_key", json.loads(explicit["body"] or b"{}"))
        enc.sandbox("demo").ensure()
        minted = Handler.records[-1]
        self.assertTrue(minted["idempotency_key"])

    def test_with_retry_retries_retryable_errors(self):
        from enclave_sdk import EnclaveError, with_retry

        calls = []

        def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise EnclaveError(
                    {"code": "QUEUE_FULL", "message": "busy", "retryable": True,
                     "retry_after_ms": 1}
                )
            return "done"

        self.assertEqual(with_retry(flaky), "done")
        self.assertEqual(len(calls), 3)

        def fatal():
            raise EnclaveError({"code": "INVALID_ARGUMENT", "message": "bad"})

        with self.assertRaises(EnclaveError):
            with_retry(fatal)

    def test_events_stream(self):
        enc = Enclave.connect(self.socket_path)
        events = list(enc.events(since=0))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].type, "operation_started")

if __name__ == "__main__":
    unittest.main()
