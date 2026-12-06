from __future__ import annotations

import http.client
import json
import os
import socket
from typing import Any, Iterator
from urllib.parse import quote, urlencode

from .errors import EnclaveConnectionError, EnclaveError, EnclaveProtocolError
from .remote import parse_tls_address, ssl_context, tls_from_env, tls_server_name, TlsOptions


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 300.0):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        try:
            self.sock.connect(self.socket_path)
        except OSError as error:
            self.sock.close()
            raise EnclaveConnectionError(self.socket_path, error) from error


class TlsHTTPConnection(http.client.HTTPSConnection):
    """An HTTPS connection that verifies a configured server name.

    The daemon is usually reached by IP while its certificate names a host,
    so the handshake verifies the override rather than the dial address.
    """

    def __init__(
        self, host: str, port: int, server_name: str, timeout: float, context
    ):
        super().__init__(host, port, context=context, timeout=timeout)
        self._server_name = server_name

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_name)
        except OSError as error:
            if self.sock is not None:
                self.sock.close()
            raise EnclaveConnectionError(f"{self.host}:{self.port}", error) from error


def segment(value: str) -> str:
    return quote(value, safe="")


def query(values: dict[str, Any]) -> str:
    filtered = {name: value for name, value in values.items() if value is not None}
    return f"?{urlencode(filtered)}" if filtered else ""


class Transport:
    def __init__(
        self,
        socket_path: str,
        client_name: str = "enclave-sdk-python/0.1.0",
        timeout: float = 300.0,
        project: str | None = None,
        tls: TlsOptions | None = None,
        token: str | None = None,
    ):
        self.socket_path = socket_path
        self.client_name = client_name
        self.timeout = timeout
        self.project = project if project is not None else os.environ.get("ENCLAVE_PROJECT")
        from_env = tls_from_env() if tls is None else None
        self.tls = tls if tls is not None else from_env
        picked = token or (from_env.token if from_env is not None else None)
        picked = picked or os.environ.get("ENCLAVE_TOKEN")
        self.token = picked or None
        self._context = None
        if self.tls is not None:
            self._context = ssl_context(self.tls)

    @property
    def peer(self) -> str:
        """Where reads fail from: the TLS address when remote, else the socket."""
        return self.tls.address if self.tls is not None else self.socket_path

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.project is not None:
            headers["Enclave-Project"] = self.project
        if extra:
            headers.update(extra)
        return headers

    def _connection(self) -> http.client.HTTPConnection:
        if self.tls is None or self._context is None:
            return UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        host, port = parse_tls_address(self.tls.address)
        return TlsHTTPConnection(
            host, port, tls_server_name(self.tls), self.timeout, self._context
        )

    def _dial(self) -> socket.socket:
        """Open a connected socket: the Unix path, or TLS-wrapped TCP."""
        if self.tls is None or self._context is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            try:
                sock.connect(self.socket_path)
            except OSError as error:
                sock.close()
                raise EnclaveConnectionError(self.socket_path, error) from error
            return sock
        host, port = parse_tls_address(self.tls.address)
        try:
            raw = socket.create_connection((host, port), timeout=self.timeout)
        except OSError as error:
            raise EnclaveConnectionError(self.tls.address, error) from error
        try:
            wrapped = self._context.wrap_socket(raw, server_hostname=tls_server_name(self.tls))
        except OSError as error:
            raw.close()
            raise EnclaveConnectionError(self.tls.address, error) from error
        wrapped.settimeout(self.timeout)
        return wrapped

    def request_json(
        self,
        method: str,
        path: str,
        body: Any | None = None,
        idempotency_key: str | None = None,
    ) -> Any:
        response = self.raw(method, path, body, idempotency_key)
        return self._parse(response[0], response[1])

    def raw(
        self,
        method: str,
        path: str,
        body: bytes | Any | None = None,
        idempotency_key: str | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, bytes]:
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        headers = self._headers(
            {
                "Enclave-Protocol": "1",
                "Enclave-Client": self.client_name,
                "Content-Type": content_type,
                "Content-Length": str(len(body or b"")),
                "Connection": "close",
                **(
                    {"Idempotency-Key": idempotency_key}
                    if idempotency_key is not None
                    else {}
                ),
            }
        )
        connection = self._connection()
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            return response.status, payload
        finally:
            connection.close()

    def request_held(
        self, method: str, path: str, body: Any | None = None
    ) -> tuple[Any, http.client.HTTPConnection]:
        payload = None if body is None else json.dumps(body).encode()
        headers = self._headers(
            {
                "Enclave-Protocol": "1",
                "Enclave-Client": self.client_name,
                "Content-Type": "application/json",
                "Content-Length": str(len(payload or b"")),
            }
        )
        connection = self._connection()
        try:
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            data = self._parse(response.status, response.read())
        except BaseException:
            connection.close()
            raise
        return data, connection

    def upgrade(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        method: str = "POST",
    ) -> tuple[socket.socket, bytes, dict[str, str]]:
        payload = json.dumps(body).encode() if body is not None else b""
        sock = self._dial()
        request = (
            f"{method} {path} HTTP/1.1\r\nHost: enclave\r\n"
            f"Enclave-Protocol: 1\r\nEnclave-Client: {self.client_name}\r\n"
        )
        if self.token is not None:
            request += f"Authorization: Bearer {self.token}\r\n"
        if self.project is not None:
            request += f"Enclave-Project: {self.project}\r\n"
        request += "Upgrade: enclave-stream/1\r\nConnection: Upgrade\r\n"
        if body is not None:
            request += (
                f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
            )
        request = request.encode() + b"\r\n" + payload
        try:
            sock.sendall(request)
            buffer = b""
            while b"\r\n\r\n" not in buffer:
                chunk = sock.recv(65536)
                if not chunk:
                    raise EnclaveProtocolError(
                        "daemon closed the connection before upgrade headers"
                    )
                buffer += chunk
            head, rest = buffer.split(b"\r\n\r\n", 1)
            lines = head.decode(errors="replace").split("\r\n")
            parts = lines[0].split()
            try:
                status = int(parts[1]) if len(parts) > 1 else 0
            except ValueError:
                raise EnclaveProtocolError(
                    f"malformed upgrade status line: {lines[0]!r}"
                ) from None
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    headers[name.strip().lower()] = value.strip()
            if status == 101:
                return sock, rest, headers
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                raise EnclaveProtocolError(
                    "malformed content-length in upgrade response"
                ) from None
            while len(rest) < length:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                rest += chunk
            self._parse(status, rest)
            raise EnclaveProtocolError(
                f"daemon returned HTTP {status} instead of an exec stream"
            )
        except Exception:
            sock.close()
            raise

    def stream(self, method: str, path: str) -> Iterator[bytes]:
        connection = self._connection()
        connection.request(
            method,
            path,
            headers=self._headers(
                {
                    "Enclave-Protocol": "1",
                    "Enclave-Client": self.client_name,
                    "Accept": "text/event-stream",
                }
            ),
        )
        response = connection.getresponse()
        try:
            if response.status >= 400:
                self._parse(response.status, response.read())
            while True:
                line = response.readline()
                if not line:
                    break
                yield line
        finally:
            response.close()
            connection.close()

    def _parse(self, status: int, payload: bytes) -> Any:
        try:
            envelope = json.loads(payload)
        except json.JSONDecodeError as error:
            raise EnclaveProtocolError(
                f"invalid response (HTTP {status}): {error}"
            ) from error
        if envelope.get("schema_version") != 1:
            raise EnclaveProtocolError(
                f"unsupported protocol schema version {envelope.get('schema_version')}"
            )
        if not envelope.get("ok"):
            error = envelope.get("error")
            if not isinstance(error, dict):
                raise EnclaveProtocolError(
                    f"daemon returned HTTP {status} without an error body"
                )
            raise EnclaveError(error, envelope.get("operation_id"))
        if status < 200 or status >= 300:
            raise EnclaveProtocolError(
                f"daemon returned HTTP {status} with a success envelope"
            )
        return envelope.get("data")
