from __future__ import annotations

import http.client
import json
import socket
from typing import Any, Iterator
from urllib.parse import quote, urlencode

from .errors import EnclaveConnectionError, EnclaveError, EnclaveProtocolError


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
    ):
        self.socket_path = socket_path
        self.client_name = client_name
        self.timeout = timeout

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
        headers = {
            "Enclave-Protocol": "1",
            "Enclave-Client": self.client_name,
            "Content-Type": content_type,
            "Content-Length": str(len(body or b"")),
            "Connection": "close",
        }
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        connection = UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            return response.status, payload
        finally:
            connection.close()

    def stream(self, method: str, path: str) -> Iterator[bytes]:
        connection = UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        connection.request(
            method,
            path,
            headers={
                "Enclave-Protocol": "1",
                "Enclave-Client": self.client_name,
                "Accept": "text/event-stream",
            },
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
