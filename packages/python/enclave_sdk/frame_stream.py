from __future__ import annotations

import json
import socket
import struct
import threading
from dataclasses import dataclass
from typing import Any, Iterator

from .errors import EnclaveConnectionError, EnclaveProtocolError

MAX_FRAME_PAYLOAD = 64 * 1024

STDOUT = 0x01
STDERR = 0x02
EXIT = 0x04
ERROR = 0x05
CONTROL = 0x06
WINDOW = 0x09
EVENT = 0x08
META = 0x0A

INITIAL_WINDOW_BYTES = 1024 * 1024


@dataclass(frozen=True)
class FramedMessage:
    type: str
    data: bytes | None = None
    value: Any = None


class FrameStream:
    """A one-way stream of meta, data, event, and exit frames."""

    def __init__(self, sock: socket.socket, head: bytes, socket_path: str):
        self._socket = sock
        self._buffer = bytearray(head)
        self._write_lock = threading.Lock()
        self._socket_path = socket_path
        self.ended = False
        self._grant_initial()

    def __iter__(self) -> Iterator[FramedMessage]:
        while True:
            frame = self.read_frame()
            if frame is None:
                self._socket.close()
                return
            kind, payload = frame
            if kind == META:
                yield FramedMessage("meta", value=json.loads(payload))
            elif kind == STDOUT:
                self._grant(len(payload))
                yield FramedMessage("stdout", data=payload)
            elif kind == STDERR:
                self._grant(len(payload))
                yield FramedMessage("stderr", data=payload)
            elif kind == EVENT:
                self._grant(len(payload))
                yield FramedMessage("event", value=json.loads(payload))
            elif kind == EXIT:
                data = json.loads(payload)
                self.ended = True
                self._socket.close()
                yield FramedMessage("exit", value=int(data.get("exit_code", 0)))
                return
            elif kind == ERROR:
                message = _error_message(payload)
                self.ended = True
                self._socket.close()
                raise EnclaveProtocolError(message)

    def read_frame(self) -> tuple[int, bytes] | None:
        header = self._read_exact(5)
        if header is None:
            return None
        kind = header[0]
        length = struct.unpack(">I", header[1:])[0]
        if length > MAX_FRAME_PAYLOAD:
            raise EnclaveProtocolError(
                f"frame payload of {length} bytes exceeds the limit"
            )
        payload = self._read_exact(length)
        if payload is None:
            raise EnclaveProtocolError("stream ended inside a frame")
        return kind, payload

    def cancel(self) -> None:
        try:
            self._write_frame(CONTROL, json.dumps({"cancel": True}).encode())
        finally:
            self.close()

    def close(self) -> None:
        self.ended = True
        try:
            self._socket.close()
        except OSError:
            pass

    def _grant(self, payload_bytes: int) -> None:
        if self.ended:
            return
        try:
            self._write_frame(WINDOW, struct.pack(">I", min(payload_bytes, 0xFFFFFFFF)))
        except (EnclaveConnectionError, OSError):
            pass

    def _grant_initial(self) -> None:
        self._grant(INITIAL_WINDOW_BYTES)

    def _write_frame(self, kind: int, payload: bytes) -> None:
        if self.ended:
            raise EnclaveProtocolError("stream has already ended")
        if len(payload) > MAX_FRAME_PAYLOAD:
            raise EnclaveProtocolError(
                f"frame payload exceeds {MAX_FRAME_PAYLOAD} bytes"
            )
        frame = bytes([kind]) + struct.pack(">I", len(payload)) + payload
        with self._write_lock:
            try:
                self._socket.sendall(frame)
            except OSError as error:
                raise EnclaveConnectionError(self._socket_path, error) from error

    def _read_exact(self, length: int) -> bytes | None:
        while len(self._buffer) < length:
            chunk = self._socket.recv(65536)
            if not chunk:
                return None
            self._buffer.extend(chunk)
        result = bytes(self._buffer[:length])
        del self._buffer[:length]
        return result


def _error_message(payload: bytes) -> str:
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        return payload.decode(errors="replace")
    if isinstance(data, dict) and isinstance(data.get("message"), str):
        return data["message"]
    return payload.decode(errors="replace")
