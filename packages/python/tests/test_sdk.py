import base64
import json
import os
import struct
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler

from enclave_sdk import Enclave, EnclaveError


def _frame(kind: int, payload: bytes) -> bytes:
    return bytes([kind]) + struct.pack(">I", len(payload)) + payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    records: list[dict[str, object]] = []
    controls: list[dict] = []

    def log_message(self, format, *args):
        return

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def _json(self, status: int, data: dict) -> None:
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _envelope(self, data) -> None:
        self._json(
            200,
            {"schema_version": 1, "ok": True, "operation_id": "op-test", "data": data},
        )

    def _error(self, status: int, code: str) -> None:
        self._json(
            status,
            {
                "schema_version": 1,
                "ok": False,
                "operation_id": "op-error",
                "error": {
                    "code": code,
                    "message": "request failed",
                    "retryable": status == 429,
                },
            },
        )

    def _route(self, method: str) -> None:
        body = self._body()
        self.records.append(
            {
                "method": method,
                "path": self.path,
                "body": body,
                "project": self.headers.get("Enclave-Project"),
                "idempotency_key": self.headers.get("Idempotency-Key"),
            }
        )
        if method == "GET" and self.path == "/v1/daemon":
            self._envelope({"daemon_version": "2.5.0", "capabilities": {}})
        elif method == "GET" and self.path.startswith("/v1/daemon/wait-ready"):
            self._envelope({"ready": True})
        elif method == "PUT" and self.path == "/v1/sandboxes/demo":
            self._envelope(
                {
                    "sandbox": {"id": "demo-1", "name": "demo", "status": "running"},
                    "changed": True,
                    "changes": [{"field": "sandbox", "applied": "create"}],
                }
            )
        elif method == "PUT" and self.path == "/v1/sandboxes/demo/workspaces/app":
            self._envelope(
                {
                    "workspace": {
                        "id": "app-1",
                        "sandbox_id": "demo-1",
                        "name": "app",
                        "status": "running",
                    },
                    "changed": True,
                    "changes": [{"field": "workspace", "applied": "create"}],
                }
            )
        elif method == "POST" and self.path.endswith("/exec/stream"):
            self.send_response_only(101)
            self.send_header("Upgrade", "enclave-stream/1")
            self.send_header("Connection", "Upgrade")
            self.send_header("Enclave-Job-Id", "job-1")
            self.end_headers()
            self.wfile.write(
                _frame(
                    0x0A,
                    json.dumps(
                        {
                            "job_id": "job-1",
                            "sandbox_id": "demo-1",
                            "workspace_id": "app-1",
                            "operation_id": "op-test",
                        }
                    ).encode(),
                )
            )
            self.wfile.write(_frame(0x01, b"first\n"))
            self.wfile.flush()
            while True:
                header = self.rfile.read(5)
                kind, length = header[0], struct.unpack(">I", header[1:])[0]
                payload = self.rfile.read(length)
                if kind == 0x06:
                    self.controls.append(json.loads(payload))
                    continue
                if kind == 0x09:
                    continue
                break
            self.wfile.write(_frame(0x01, b"got:" + payload))
            self.wfile.write(
                _frame(0x04, json.dumps({"exit_code": 0, "duration_ms": 4}).encode())
            )
            self.wfile.flush()
            self.close_connection = True
        elif method == "POST" and self.path.endswith("/exec"):
            self._envelope(
                {
                    "exit_code": 0,
                    "stdout_base64": base64.b64encode(b"v3.12\n").decode(),
                    "stderr_base64": "",
                    "truncated": False,
                    "duration_ms": 4,
                    "effective_cwd": "/home",
                }
            )
        elif method == "PUT" and "/files?" in self.path:
            self._envelope({"bytes_written": len(body)})
        elif method == "GET" and "/files?" in self.path:
            payload = b"file-body"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        elif method == "GET" and self.path == "/v1/stats":
            self._envelope({"count": 2, "items": []})
        elif method == "GET" and self.path.endswith("/snapshots"):
            self._envelope([{"name": "snap-1", "path": "/state/snap-1"}])
        elif method == "POST" and self.path.endswith("/snapshots"):
            self._envelope({"name": "snap-1"})
        elif method == "POST" and self.path.endswith("/snapshots/snap-1/restore"):
            self._envelope({"restored": "snap-1"})
        elif method == "DELETE" and self.path.endswith("/snapshots/snap-1"):
            self._envelope({"deleted": "snap-1"})
        elif method == "GET" and self.path.endswith("/snapshots/snap-1/verify"):
            self._envelope({"valid": True, "files": 1})
        elif method == "GET" and "/snapshots/diff?" in self.path:
            self._envelope({"changed": []})
        elif method == "GET" and self.path.endswith("/processes?tree=True"):
            self._envelope([{"pid": 42, "state": "S", "children": []}])
        elif method == "GET" and self.path.endswith("/processes/42"):
            self._envelope({"pid": 42, "state": "S"})
        elif method == "POST" and self.path.endswith("/processes/42/signal"):
            self._envelope({"pid": 42, "signaled": True})
        elif method == "POST" and self.path.endswith("/processes/42/kill"):
            self._envelope({"pid": 42, "killed": True})
        elif method == "POST" and self.path.endswith("/processes/kill-all"):
            self._envelope({"signaled": 1, "killed": 0, "remaining": 0})
        elif method == "GET" and self.path.endswith("/jobs"):
            self._envelope([{"id": "job-1", "status": "running"}])
        elif method == "POST" and self.path.endswith("/jobs/job-1/cancel"):
            self._envelope({"job_id": "job-1", "cancelled": True})
        elif method == "POST" and self.path == "/v1/leases":
            self._envelope(
                {
                    "lease_id": "lease-1",
                    "holder": "test",
                    "target": {"sandbox": "demo"},
                    "expires_at": "2026-01-01T00:01:00Z",
                    "ttl_ms": 5000,
                    "on_release": {"workspaces": "keep", "if_last": None},
                    "uid": 1000,
                    "connection_bound": False,
                    "project": "default",
                    "best_effort": True,
                }
            )
        elif method == "GET" and self.path == "/v1/leases":
            self._envelope(
                [
                    {
                        "lease_id": "lease-1",
                        "holder": "test",
                        "target": {"sandbox": "demo"},
                        "expires_at": "2026-01-01T00:01:00Z",
                        "ttl_ms": 5000,
                        "on_release": {"workspaces": "keep", "if_last": None},
                        "uid": 1000,
                        "connection_bound": False,
                        "project": "default",
                        "best_effort": True,
                    }
                ]
            )
        elif method == "DELETE" and self.path == "/v1/leases/lease-1":
            self._envelope(
                {
                    "lease_id": "lease-1",
                    "holder": "test",
                    "target": {"sandbox": "demo"},
                    "expires_at": "2026-01-01T00:01:00Z",
                    "ttl_ms": 5000,
                    "on_release": {"workspaces": "keep", "if_last": None},
                    "uid": 1000,
                    "connection_bound": False,
                    "project": "default",
                    "best_effort": True,
                    "released": True,
                }
            )
        elif method == "GET" and self.path == "/v1/templates":
            self._envelope([{"name": "node", "version": "1"}])
        elif method == "POST" and self.path == "/v1/templates":
            self._envelope({"name": "node", "version": "1"})
        elif method == "POST" and self.path == "/v1/templates/node/1/instantiate":
            self._envelope({"workspace": {"id": "app-1", "name": "app"}})
        elif method == "DELETE" and self.path == "/v1/templates/node/1":
            self._envelope({"removed": True})
        elif method == "GET" and self.path == "/v1/templates?scope=user":
            self._envelope([{"name": "node", "version": "1"}])
        elif method == "POST" and self.path == "/v1/templates/build":
            self._envelope({"name": "node", "version": "2"})
        elif method == "POST" and self.path == "/v1/templates/node/1/export":
            self._envelope({"name": "node", "version": "1", "archive": "/tmp/node.tgz"})
        elif method == "POST" and self.path == "/v1/templates/import":
            self._envelope({"name": "node", "version": "1"})
        elif method == "POST" and self.path == "/v1/templates/fetch":
            self._envelope({"name": "node", "version": "3"})
        elif method == "POST" and self.path == "/v1/leases":
            self._envelope({"lease_id": "lease-1"})
        elif method == "DELETE" and self.path == "/v1/leases/lease-1":
            self._envelope({"lease_id": "lease-1", "released": True})
        elif method == "GET" and self.path == "/v1/operations/op-1":
            self._envelope(
                {
                    "operation_id": "op-1",
                    "kind": "workspace.start",
                    "state": "running",
                    "project": "default",
                    "target": {},
                    "actor": {"uid": 0},
                    "started_at": "2026-01-01T00:00:00Z",
                    "phases": [{"name": "a", "ms": 1}],
                }
            )
        elif method == "POST" and self.path == "/v1/operations/op-1/cancel":
            self._envelope(
                {
                    "operation_id": "op-1",
                    "kind": "workspace.start",
                    "state": "cancelled",
                    "project": "default",
                    "target": {"sandbox": "demo-1", "workspace": "app-1"},
                    "actor": {"uid": 0},
                    "started_at": "2026-01-01T00:00:00Z",
                    "finished_at": "2026-01-01T00:00:01Z",
                    "phases": [],
                }
            )
        elif method == "GET" and "/files/stream?" in self.path:
            self.send_response_only(101)
            self.send_header("Upgrade", "enclave-stream/1")
            self.send_header("Connection", "Upgrade")
            self.send_header("Enclave-Operation-Id", "op-stream")
            self.end_headers()
            self.wfile.write(
                _frame(0x0A, json.dumps({"stream": "file", "path": "/home/x"}).encode())
            )
            self.wfile.write(_frame(0x01, b"file-body"))
            self.wfile.write(_frame(0x04, json.dumps({"exit_code": 0}).encode()))
            self.wfile.flush()
            self.close_connection = True
        elif method == "GET" and "/ls?" in self.path:
            self._envelope(
                [
                    {
                        "name": "notes.md",
                        "path": "/home/notes.md",
                        "kind": "file",
                        "size": 9,
                        "mode": 420,
                    }
                ]
            )
        elif method == "POST" and self.path.endswith("/workspaces/app/clone"):
            payload = json.loads(body or b"{}")
            if "names" in payload:
                self._envelope(
                    [{"name": name, "status": "running"} for name in payload["names"]]
                )
            else:
                self._envelope({"name": payload.get("as"), "status": "running"})
        elif method == "GET" and self.path.endswith("/network/summary"):
            self._envelope({"allowed": 3, "denied": 1})
        elif method == "GET" and "/network/log?" in self.path:
            self._envelope({"entries": [{"seq": 1, "verdict": "deny"}], "next_seq": 2})
        elif method == "GET" and self.path == "/v1/network/lists":
            self._envelope({"lists": [{"name": "team"}]})
        elif method == "POST" and self.path == "/v1/network/lists":
            self._envelope({"name": "team", "version": "1"})
        elif method == "GET" and self.path.split("?")[0] == "/v1/network/ca":
            self._envelope({"certificate_pem": "PEM", "sha256": "ab" * 32})
        elif method == "GET" and self.path == "/v1/network/stats":
            self._envelope({"running": True, "stats": {"queries": 9}})
        elif method == "PUT" and self.path == "/v1/network/layers/system":
            self._envelope({"generation": 1, "layer": {}})
        elif method == "DELETE" and self.path == "/v1/network/layers/system":
            self._envelope({"cleared": True})
        elif method == "POST" and self.path.endswith("/network/validate"):
            self._envelope({"valid": True})
        elif method == "POST" and self.path.endswith("/network/explain"):
            self._envelope({"decision": {"verdict": "allow"}})
        elif method == "POST" and self.path.endswith("/network/rules"):
            self._envelope({"generation": 2})
        elif method == "POST" and self.path.endswith("/network/mode"):
            self._envelope({"mode": "monitor"})
        elif method == "PUT" and "/network/profile/" in self.path:
            self._envelope({"profile": "install"})
        elif method == "POST" and self.path.endswith("/use"):
            self._envelope({"profile": "install", "generation": 3})
        elif method == "GET" and self.path == "/v1/network/report":
            self._envelope({"total": 5})
        elif method == "GET" and self.path == "/v1/network/presets":
            self._envelope({"presets": [{"name": "none"}]})
        elif method == "POST" and self.path == "/v1/network/block":
            self._envelope({"target": "evil.test", "workspaces": 0})
        elif method == "GET" and self.path == "/v1/network/feeds":
            self._envelope({"feeds": []})
        elif method == "POST" and self.path == "/v1/network/feeds":
            self._envelope({"list": "ads"})
        elif method == "POST" and self.path == "/v1/network/ca":
            self._envelope({"project": "default", "created": True})
        elif method == "POST" and self.path == "/v1/network/ca/rotate":
            self._envelope({"rotated": True})
        elif method == "GET" and self.path.startswith("/v1/network/ca/status"):
            self._envelope({"provisioned": True})
        elif method == "POST" and self.path == "/v1/network/ca/attach":
            self._envelope({"project": "default"})
        elif method == "POST" and self.path == "/v1/network/ca/detach":
            self._envelope({"detached": True})
        elif method == "GET" and self.path == "/v1/projects/default/ceiling":
            self._envelope({"deny_default_allow": False})
        elif method == "PUT" and self.path == "/v1/projects/default/ceiling":
            self._envelope({"deny_default_allow": True})
        elif method == "GET" and self.path.startswith("/v1/network/layers/project"):
            self._envelope({"generation": 1})
        elif method == "PUT" and self.path.startswith("/v1/network/layers/project"):
            self._envelope({"generation": 2})
        elif method == "DELETE" and self.path.startswith("/v1/network/layers/project"):
            self._envelope({"cleared": True})
        elif method == "GET" and self.path.startswith("/v1/network/lists/ads/diff"):
            self._envelope({"added": ["b.test"], "removed": []})
        elif method == "POST" and self.path == "/v1/network/lists/ads/rollback":
            self._envelope({"version": "1"})
        elif method == "GET" and self.path == "/v1/templates/node/1":
            self._envelope({"name": "node", "version": "1"})
        elif method == "GET" and "/archive?" in self.path:
            self.send_response_only(101)
            self.send_header("Upgrade", "enclave-stream/1")
            self.send_header("Connection", "Upgrade")
            self.send_header("Enclave-Operation-Id", "op-archive")
            self.end_headers()
            self.wfile.write(
                _frame(
                    0x0A,
                    json.dumps({"stream": "snapshot-archive", "snapshot": "snap-1"}).encode(),
                )
            )
            self.wfile.write(_frame(0x01, b"archive-bytes"))
            self.wfile.write(_frame(0x04, json.dumps({"exit_code": 0}).encode()))
            self.wfile.flush()
            self.close_connection = True
        elif method == "POST" and "/snapshots/import-stream?" in self.path:
            self._envelope({"received": len(body), "complete": "final=true" in self.path})
        elif method == "DELETE" and self.path in (
            "/v1/sandboxes/demo",
            "/v1/sandboxes/demo/workspaces/app",
        ):
            self._envelope({"changed": True})
        elif method == "POST" and self.path == "/v1/project/shutdown":
            self._envelope({"project": "default", "results": [], "remaining": []})
        elif method == "GET" and self.path.startswith("/v1/events"):
            payload = (
                'id: 1\nevent: operation_started\ndata: {"seq":1,"type":"operation_started",'
                '"at":"2026-01-01T00:00:00Z","project":"default","data":{}}\n\n'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        else:
            self._error(404, "PATH_NOT_FOUND")

    def do_GET(self):
        self._route("GET")

    def do_PUT(self):
        self._route("PUT")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class SdkTest(unittest.TestCase):
    def setUp(self):
        Handler.records = []
        Handler.controls = []
        self.directory = tempfile.TemporaryDirectory()
        socket_path = os.path.join(self.directory.name, "manager.sock")
        self.server = UnixServer(socket_path, Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.socket_path = socket_path

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.directory.cleanup()

    def test_connect_ensure_exec_and_files(self):
        enc = Enclave.connect(self.socket_path)
        sandbox = enc.sandbox("demo")
        ensured = sandbox.ensure(suite="bookworm")
        self.assertEqual(ensured.value.name, "demo")
        self.assertTrue(ensured.changed)
        workspace = sandbox.workspace("app").ensure(memory_mb=256)
        self.assertEqual(workspace.value.status, "running")

        result = sandbox.workspace("app").exec(
            ["/bin/sh", "-lc", "python3 --version"], env={"NODE_ENV": "test"}
        )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, b"v3.12\n")
        exec_record = next(
            record
            for record in Handler.records
            if str(record["path"]).endswith("/workspaces/app/exec")
        )
        self.assertIn(b"NODE_ENV", exec_record["body"])

        sandbox.workspace("app").files.write("/home/notes.md", b"hello")
        self.assertEqual(sandbox.workspace("app").files.read("/home/notes.md"), b"file-body")
        self.assertEqual(sandbox.workspace("app").files.list("/home")[0].name, "notes.md")

    def test_sandbox_ensure_sends_plugin_bootstrap_fields(self):
        import json

        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").ensure(
            bootstrap_method="plugin:bootstrap-oci", image="alpine:3.19", suite="oci"
        )
        record = next(
            record
            for record in Handler.records
            if str(record["path"]) == "/v1/sandboxes/demo"
        )
        payload = json.loads(record["body"].decode())
        self.assertEqual(payload["bootstrap_method"], "plugin:bootstrap-oci")
        self.assertEqual(payload["image"], "alpine:3.19")
        self.assertEqual(payload["suite"], "oci")

    def test_shared_project_header(self):
        enclave = Enclave.connect(socket_path=self.socket_path, project="alpha")
        self.assertEqual(enclave.transport.project, "alpha")
        self.assertEqual(Handler.records[0]["project"], "alpha")

    def test_errors_are_typed(self):
        enc = Enclave.connect(self.socket_path)
        with self.assertRaises(EnclaveError) as caught:
            enc.sandbox("missing").get()
        self.assertEqual(caught.exception.code, "PATH_NOT_FOUND")

    def test_exec_streams_output_and_stdin(self):
        enc = Enclave.connect(self.socket_path)
        stream = enc.sandbox("demo").workspace("app").exec_stream(
            ["cat"], pty=True, rows=30, cols=90
        )
        self.assertEqual(stream.job_id, "job-1")
        stream.resize(100, 40)
        stream.write_stdin("hello\n")
        output = list(stream)
        result = stream.wait()
        self.assertEqual([chunk.data for chunk in output], [b"first\n", b"got:hello\n"])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(stream.meta["workspace_id"], "app-1")
        self.assertEqual(Handler.controls, [{"resize": {"cols": 100, "rows": 40}}])

    def test_operations_can_be_cancelled(self):
        enc = Enclave.connect(self.socket_path)
        operation = enc.operations.cancel("op-1")
        self.assertEqual(operation.operation_id, "op-1")
        self.assertEqual(operation.state, "cancelled")

    def test_framed_file_stream(self):
        enc = Enclave.connect(self.socket_path)
        stream = enc.sandbox("demo").workspace("app").stream_file("/home/x")
        body = b""
        exited = False
        for message in stream:
            if message.type == "stdout":
                body += message.data
            if message.type == "exit":
                exited = True
        self.assertEqual(body, b"file-body")
        self.assertTrue(exited)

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

    def test_processes_and_jobs(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        self.assertEqual(ws.processes(tree=True)[0]["state"], "S")
        self.assertEqual(ws.process(42)["pid"], 42)
        ws.signal(42, "TERM")
        ws.kill(42)
        self.assertEqual(ws.kill_all(100)["remaining"], 0)
        self.assertEqual(ws.jobs()[0]["id"], "job-1")
        ws.cancel_job("job-1")

    def test_snapshots(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        self.assertEqual(ws.snapshots()[0]["name"], "snap-1")
        self.assertEqual(ws.create_snapshot("snap-1")["name"], "snap-1")
        self.assertEqual(ws.restore_snapshot("snap-1")["restored"], "snap-1")
        self.assertEqual(ws.verify_snapshot("snap-1")["valid"], True)
        self.assertEqual(ws.diff_snapshots("snap-0", "snap-1")["changed"], [])
        self.assertEqual(ws.delete_snapshot("snap-1")["deleted"], "snap-1")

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

    def test_snapshot_archive_download_and_upload(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        stream = ws.download_archive("snap-1", offset=16)
        body = b""
        meta = None
        for message in stream:
            if message.type == "meta":
                meta = message.value
            if message.type == "stdout":
                body += message.data
        self.assertEqual(meta["snapshot"], "snap-1")
        self.assertEqual(body, b"archive-bytes")
        call = next(
            record
            for record in Handler.records
            if "/archive?" in str(record["path"])
        )
        self.assertEqual(call["method"], "GET")
        self.assertTrue(call["path"].endswith("/snapshots/snap-1/archive?offset=16"))
        result = ws.upload_chunk(
            "session-1", 0, True, b"chunk-bytes", name="snap-2", replace=True
        )
        self.assertEqual(result["received"], len(b"chunk-bytes"))
        call = Handler.records[-1]
        self.assertEqual(call["method"], "POST")
        self.assertIn("/snapshots/import-stream?", call["path"])
        self.assertIn("session=session-1", call["path"])
        self.assertIn("offset=0", call["path"])
        self.assertIn("final=true", call["path"])
        self.assertIn("name=snap-2", call["path"])
        self.assertIn("replace=true", call["path"])
        self.assertEqual(call["body"], b"chunk-bytes")

    def test_template_get(self):
        enc = Enclave.connect(self.socket_path)
        template = enc.templates.get("node", "1")
        self.assertEqual(template["name"], "node")
        call = Handler.records[-1]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["path"], "/v1/templates/node/1")

    def test_events_stream(self):
        enc = Enclave.connect(self.socket_path)
        events = list(enc.events(since=0))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].type, "operation_started")

    def test_wait_ready(self):
        enc = Enclave.connect(self.socket_path)
        self.assertIsNone(enc.wait_ready(timeout=5.0))

    def test_bound_lease_acquires_and_releases(self):
        from enclave_sdk import BoundLease

        enc = Enclave.connect(self.socket_path)
        lease = enc.leases.acquire_bound(target={"sandbox": "demo"})
        self.assertIsInstance(lease, BoundLease)
        self.assertEqual(lease.lease_id, "lease-1")
        self.assertEqual(lease.release().lease_id, "lease-1")

    def test_explicit_idempotency_keys_reach_the_header(self):
        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").ensure(idempotency_key="key-1")
        explicit = Handler.records[-1]
        self.assertEqual(explicit["idempotency_key"], "key-1")
        self.assertNotIn("idempotency_key", json.loads(explicit["body"] or b"{}"))
        enc.sandbox("demo").ensure()
        minted = Handler.records[-1]
        self.assertTrue(minted["idempotency_key"])

    def test_shutdown_project_sends_mode_timeout_and_wait(self):
        enc = Enclave.connect(self.socket_path)
        result = enc.shutdown_project(mode="pause", wait_for_leases_ms=1000)
        self.assertEqual(result["remaining"], [])
        call = next(
            record
            for record in Handler.records
            if record["path"] == "/v1/project/shutdown"
        )
        self.assertEqual(
            json.loads(call["body"]),
            {
                "mode": "pause",
                "timeout_ms": 60_000,
                "wait": True,
                "wait_for_leases_ms": 1000,
            },
        )

    def test_deletes_wait_for_leases_only_when_asked(self):
        enc = Enclave.connect(self.socket_path)
        enc.sandbox("demo").delete()
        self.assertEqual(Handler.records[-1]["body"], b"")
        enc.sandbox("demo").workspace("app").delete(wait_for_leases_ms=500)
        self.assertEqual(
            json.loads(Handler.records[-1]["body"]),
            {"wait_for_leases_ms": 500},
        )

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
