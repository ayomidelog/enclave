import os
import tempfile
import unittest
from support import SdkTestBase
from enclave_sdk import Enclave, parse_connection_file, read_connection_file


class ConnectionFileTest(unittest.TestCase):

    def test_parses_connection_subset(self):
        parsed = parse_connection_file(
            "# a comment\n"
            "[connection]\n"
            'socket = "/tmp/custom/manager.sock" # trailing\n'
            'mode = "system"\n'
            "\n"
            "[project]\n"
            'name = "acme"\n'
            "\n"
            "[defaults]\n"
            'sandbox = "demo"\n'
            "ignored = 42\n"
        )
        self.assertEqual(parsed.socket, "/tmp/custom/manager.sock")
        self.assertEqual(parsed.mode, "system")
        self.assertEqual(parsed.project, "acme")

    def test_disagreeing_id_and_name_raise(self):
        with self.assertRaises(ValueError):
            parse_connection_file('[project]\nname = "a"\nid = "b"\n')

    def test_nearest_file_wins_walking_up(self):
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "enclave.toml"), "w") as handle:
                handle.write('[project]\nname = "outer"\n')
            nested = os.path.join(directory, "a", "b")
            os.makedirs(nested)
            with open(os.path.join(directory, "a", "enclave.toml"), "w") as handle:
                handle.write('[connection]\nsocket = "/tmp/inner.sock"\n')
            found = read_connection_file(nested)
            self.assertEqual(found.socket, "/tmp/inner.sock")
            self.assertIsNone(found.project)

    def test_ssh_mode_refuses_to_connect(self):
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "enclave.toml"), "w") as handle:
                handle.write("[connection]\nmode = 'ssh://h:22/x.sock'\n")
            previous = os.getcwd()
            try:
                os.chdir(directory)
                with self.assertRaises(ValueError):
                    Enclave.connect(socket_path=None)
            finally:
                os.chdir(previous)


class ConnectionFileConnectTest(SdkTestBase):

    def test_connect_uses_the_connection_file(self):
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "enclave.toml"), "w") as handle:
                handle.write(
                    f"[connection]\nsocket = {self.socket_path!r}\n"
                    "\n[project]\nname = 'acme'\n"
                )
            previous = os.getcwd()
            old_socket = os.environ.pop("ENCLAVE_SOCKET", None)
            try:
                os.chdir(directory)
                enc = Enclave.connect()
                self.assertEqual(enc.transport.socket_path, self.socket_path)
                self.assertEqual(enc.transport.project, "acme")
            finally:
                os.chdir(previous)
                if old_socket is not None:
                    os.environ["ENCLAVE_SOCKET"] = old_socket


if __name__ == "__main__":
    unittest.main()
