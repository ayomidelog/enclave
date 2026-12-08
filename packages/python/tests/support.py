import base64
import json
import os
import struct
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
import unittest
from enclave_sdk import Enclave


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
        elif method == "GET" and self.path == "/v1/sandboxes/demo/services":
            self._envelope(
                [
                    {
                        "workspace_id": "w-1",
                        "workspace_name": "db",
                        "service_name": "db.demo.enclave",
                        "status": "running",
                        "bridge_ip": "10.200.0.61",
                        "published_ports": [],
                    }
                ]
            )
        elif self.path.startswith("/v1/sandboxes/demo/mesh/links"):
            if method == "GET":
                self._envelope([])
            elif method == "POST":
                self._envelope(
                    [
                        {
                            "from_workspace": "a",
                            "to_workspace": "b",
                            "port": 5432,
                            "protocol": "tcp",
                        }
                    ]
                )
            elif method == "DELETE":
                self._envelope([])
            else:
                self._error(405, "METHOD_NOT_ALLOWED", method)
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
        elif method == "GET" and self.path == "/v1/projects/acme/usage":
            self._envelope({"project": "acme", "running_workspaces": 2})
        elif method == "GET" and self.path.startswith(
            "/v1/projects/acme/usage/history"
        ):
            self._envelope(
                [
                    {
                        "start": "2026-12-07T10:00:00Z",
                        "samples": 2,
                        "workspaces_avg": 1.5,
                        "workspaces_max": 2,
                        "memory_bytes_avg": 200.0,
                        "cpu_percent_avg": 20.0,
                        "disk_bytes_avg": 0.0,
                    }
                ]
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


class SdkTestBase(unittest.TestCase):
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
