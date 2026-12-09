import json
import os
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler

from enclave_sdk import (
    EnclaveError,
    RemoteOptions,
    SshOptions,
    SshTunnel,
    TlsOptions,
    parse_ssh_url,
    parse_tls_address,
    split_host_port,
)
from enclave_sdk.ssh import ssh_args
from enclave_sdk.transport import Transport


def openssl_available() -> bool:
    return shutil.which("openssl") is not None


def make_certs(directory: str) -> dict[str, str]:
    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True)

    ca_key = os.path.join(directory, "ca.key")
    ca = os.path.join(directory, "ca.crt")
    run(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca, "-days", "1", "-subj", "/CN=Test CA",
    )
    server_key = os.path.join(directory, "server.key")
    server_csr = os.path.join(directory, "server.csr")
    server_cert = os.path.join(directory, "server.crt")
    run(
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", server_key, "-out", server_csr, "-subj", "/CN=localhost",
    )
    ext = os.path.join(directory, "server.ext")
    with open(ext, "w") as handle:
        handle.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    run(
        "x509", "-req", "-in", server_csr, "-CA", ca,
        "-CAkey", ca_key, "-out", server_cert,
        "-days", "1", "-extfile", ext, "-CAcreateserial",
    )
    client_key = os.path.join(directory, "client.key")
    client_csr = os.path.join(directory, "client.csr")
    client_cert = os.path.join(directory, "client.crt")
    run(
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", client_key, "-out", client_csr, "-subj", "/CN=tester",
    )
    client_ext = os.path.join(directory, "client.ext")
    with open(client_ext, "w") as handle:
        handle.write("extendedKeyUsage=clientAuth\n")
    run(
        "x509", "-req", "-in", client_csr, "-CA", ca,
        "-CAkey", ca_key, "-out", client_cert,
        "-days", "1", "-extfile", client_ext,
        "-CAserial", os.path.join(directory, "ca.srl"),
    )
    return {
        "ca": ca,
        "server_key": server_key,
        "server_cert": server_cert,
        "client_key": client_key,
        "client_cert": client_cert,
    }


def read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


class TlsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, format, *args):
        return

    def _json(self, status: int, data: dict) -> None:
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        peer = self.connection.getpeercert()
        authorization = self.headers.get("Authorization")
        TlsHandler.seen.append({"peer": peer, "authorization": authorization})
        if not peer and authorization != "Bearer test-token":
            self._json(401, {
                "schema_version": 1, "ok": False, "operation_id": "op-test",
                "error": {"code": "UNAUTHENTICATED", "message": "denied", "retryable": False},
            })
            return
        self._json(200, {
            "schema_version": 1, "ok": True, "operation_id": "op-test",
            "data": {"status": "pong"},
        })


class TlsServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


class ParseTests(unittest.TestCase):
    def test_tls_addresses(self) -> None:
        self.assertEqual(parse_tls_address("build-01:7443"), ("build-01", 7443))
        self.assertEqual(parse_tls_address("[::1]:7443"), ("::1", 7443))
        with self.assertRaises(ValueError):
            parse_tls_address("build-01")
        with self.assertRaises(ValueError):
            parse_tls_address(":7443")

    def test_ssh_destinations_and_urls(self) -> None:
        self.assertEqual(split_host_port("build-01:2222"), ("build-01", 2222))
        self.assertEqual(split_host_port("deploy@build-01"), ("deploy@build-01", None))
        self.assertEqual(split_host_port("[::1]:2222"), ("[::1]", 2222))
        self.assertEqual(split_host_port("[::1]"), ("[::1]", None))
        url = parse_ssh_url("ssh://build-01:2222/run/enclave/manager.sock")
        self.assertEqual(url.destination, "build-01")
        self.assertEqual(url.port, 2222)
        self.assertEqual(url.remote_socket, "/run/enclave/manager.sock")
        bare = parse_ssh_url("ssh://deploy@build-01")
        self.assertEqual(bare.destination, "deploy@build-01")
        self.assertIsNone(bare.port)
        self.assertIsNone(bare.remote_socket)
        with self.assertRaises(ValueError):
            parse_ssh_url("ssh://")
        with self.assertRaises(ValueError):
            parse_ssh_url("http://x")

    def test_ssh_args(self) -> None:
        options = SshOptions(
            destination="deploy@build-01",
            remote_socket="/run/enclave/manager.sock",
            port=2222,
            identity_file="/tmp/client_key",
            ssh_options=("StrictHostKeyChecking=yes",),
        )
        self.assertEqual(
            ssh_args(options, "/tmp/local.sock:/run/enclave/manager.sock"),
            [
                "-nNT", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                "-L", "/tmp/local.sock:/run/enclave/manager.sock",
                "-p", "2222", "-i", "/tmp/client_key",
                "-o", "StrictHostKeyChecking=yes", "deploy@build-01",
            ],
        )


@unittest.skipUnless(openssl_available(), "openssl is missing")
class TlsTransportTests(unittest.TestCase):
    def test_certificate_and_token_auth(self) -> None:
        directory = tempfile.mkdtemp(prefix="enclave-py-tls-")
        try:
            certs = make_certs(directory)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(certs["server_cert"], certs["server_key"])
            context.load_verify_locations(cafile=certs["ca"])
            context.verify_mode = ssl.CERT_OPTIONAL
            TlsHandler.seen = []
            server = TlsServer(("127.0.0.1", 0), TlsHandler)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                with_cert = Transport(
                    "/nonexistent.sock",
                    tls=TlsOptions(
                        address=f"127.0.0.1:{port}",
                        ca=read(certs["ca"]),
                        cert=read(certs["client_cert"]),
                        key=read(certs["client_key"]),
                        server_name="localhost",
                    ),
                )
                self.assertEqual(
                    with_cert.request_json("GET", "/v1/daemon"), {"status": "pong"}
                )
                with_token = Transport(
                    "/nonexistent.sock",
                    tls=TlsOptions(
                        address=f"127.0.0.1:{port}",
                        ca=read(certs["ca"]),
                        server_name="localhost",
                    ),
                    token="test-token",
                )
                self.assertEqual(
                    with_token.request_json("GET", "/v1/daemon"), {"status": "pong"}
                )
                denied = Transport(
                    "/nonexistent.sock",
                    tls=TlsOptions(
                        address=f"127.0.0.1:{port}",
                        ca=read(certs["ca"]),
                        server_name="localhost",
                    ),
                    token="wrong",
                )
                with self.assertRaises(EnclaveError) as raised:
                    denied.request_json("GET", "/v1/daemon")
                self.assertEqual(raised.exception.code, "UNAUTHENTICATED")
                self.assertTrue(TlsHandler.seen[0]["peer"])
                subject = {
                    pair[0]: pair[1]
                    for rdn in TlsHandler.seen[0]["peer"]["subject"]
                    for pair in rdn
                }
                self.assertEqual(subject["commonName"], "tester")
                self.assertEqual(TlsHandler.seen[1]["authorization"], "Bearer test-token")
            finally:
                server.shutdown()
                server.server_close()
        finally:
            shutil.rmtree(directory, ignore_errors=True)


class SshTunnelTests(unittest.TestCase):
    def test_failures_name_the_destination(self) -> None:
        with self.assertRaises(ValueError) as raised:
            SshTunnel.establish(
                SshOptions(
                    destination="build-01",
                    remote_socket="/run/enclave/manager.sock",
                    ssh_binary="/nonexistent-ssh-binary",
                    timeout=2.0,
                )
            )
        self.assertIn("SSH tunnel to build-01 failed", str(raised.exception))
        script = os.path.join(tempfile.gettempdir(), f"enclave-false-ssh-{os.getpid()}.sh")
        with open(script, "w") as handle:
            handle.write("#!/bin/sh\necho 'ssh: badness' >&2\nexit 255\n")
        os.chmod(script, 0o755)
        try:
            with self.assertRaises(ValueError) as raised:
                SshTunnel.establish(
                    SshOptions(
                        destination="build-01",
                        remote_socket="/run/enclave/manager.sock",
                        ssh_binary=script,
                        timeout=2.0,
                    )
                )
            self.assertIn("badness", str(raised.exception))
        finally:
            os.unlink(script)

    def test_tunnel_waits_and_cleans_up(self) -> None:
        stub = os.path.join(tempfile.gettempdir(), f"enclave-stub-ssh-{os.getpid()}.py")
        with open(stub, "w") as handle:
            handle.write(
                "#!/usr/bin/env python3\n"
                "import socket, sys, time\n"
                "forward = sys.argv[sys.argv.index('-L') + 1]\n"
                "local = forward.split(':')[0]\n"
                "server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "server.bind(local)\n"
                "server.listen(1)\n"
                "time.sleep(30)\n"
            )
        os.chmod(stub, 0o755)
        try:
            with SshTunnel.establish(
                SshOptions(
                    destination="build-01",
                    remote_socket="/run/enclave/manager.sock",
                    ssh_binary=stub,
                    timeout=5.0,
                )
            ) as tunnel:
                self.assertTrue(tunnel.path.endswith("manager.sock"))
                self.assertTrue(os.path.exists(tunnel.path))
                directory = os.path.dirname(tunnel.path)
            tunnel.close()
            self.assertFalse(os.path.exists(directory))
            self.assertFalse(os.path.exists(tunnel.path))
        finally:
            os.unlink(stub)


if __name__ == "__main__":
    unittest.main()
