import unittest


class SpawnTest(unittest.TestCase):
    def test_spawn_fails_cleanly_when_the_binary_is_missing(self):
        from enclave_sdk import EnclaveConnectionError, SpawnedEnclave

        with self.assertRaises(EnclaveConnectionError):
            SpawnedEnclave.spawn(binary="/nonexistent/enclave-binary", sudo=False)

    def test_spawn_fails_cleanly_when_the_daemon_exits_early(self):
        from enclave_sdk import EnclaveConnectionError, SpawnedEnclave

        with self.assertRaises(EnclaveConnectionError):
            SpawnedEnclave.spawn(binary="/bin/false", sudo=False, timeout=2.0)

if __name__ == "__main__":
    unittest.main()
