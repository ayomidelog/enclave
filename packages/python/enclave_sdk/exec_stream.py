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
STDIN = 0x03
EXIT = 0x04
ERROR = 0x05
CONTROL = 0x06
PING = 0x07
WINDOW = 0x09
META = 0x0A

INITIAL_WINDOW_BYTES = 1024 * 1024


@dataclass(frozen=True)
class StreamChunk:
    stream: str
    data: bytes


@dataclass(frozen=True)
class ExecStreamResult:
    exit_code: int
    duration_ms: int


class ExecStream:
    """An open framed exec connection.

    Iterating yields ``StreamChunk`` values until the daemon sends its exit
    frame. ``write_stdin`` and ``cancel`` may be called from another thread while
    iteration is blocked on output.
    """

    def __init__(self, sock: socket.socket, head: bytes, job_id: str, socket_path: str):
        self._socket = sock
        self._buffer = bytearray(head)
        self._write_lock = threading.Lock()
        self._socket_path = socket_path
        self.job_id = job_id
        self.meta: dict[str, Any] | None = None
        self.result: ExecStreamResult | None = None
        self.ended = False
        self._grant_initial()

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
            raise EnclaveProtocolError("exec stream ended inside a frame")
        return kind, payload

    def __iter__(self) -> Iterator[StreamChunk]:
        while True:
            frame = self.read_frame()
            if frame is None:
                self._socket.close()
                raise EnclaveProtocolError("exec stream closed before an exit frame")
            kind, payload = frame
            if kind == PING:
                # The daemon cancels streams whose client goes silent past
                # its liveness deadline; echoing its Ping (any frame counts
                # as proof of life) keeps an idle-but-attached stream alive.
                try:
                    self._write_frame(PING, payload)
                except (EnclaveConnectionError, OSError):
                    pass
            elif kind == META:
                self.meta = _parse_frame_json(payload, "meta")
            elif kind in (STDOUT, STDERR):
                self._grant(len(payload))
                yield StreamChunk("stdout" if kind == STDOUT else "stderr", payload)
            elif kind == EXIT:
                data = _parse_frame_json(payload, "exit")
                try:
                    self.result = ExecStreamResult(
                        exit_code=int(data["exit_code"]),
                        duration_ms=int(data["duration_ms"]),
                    )
                except (KeyError, TypeError, ValueError) as error:
                    raise EnclaveProtocolError(
                        f"malformed exit frame: {error}"
                    ) from None
                self.ended = True
                self._socket.close()
                return
            elif kind == ERROR:
                self.ended = True
                self._socket.close()
                raise EnclaveProtocolError(_error_message(payload))

    def wait(self) -> ExecStreamResult:
        if self.result is not None:
            return self.result
        for _ in self:
            pass
        if self.result is None:
            raise EnclaveProtocolError("exec stream ended without an exit frame")
        return self.result

    def write_stdin(self, data: bytes | str) -> None:
        payload = data.encode() if isinstance(data, str) else data
        for start in range(0, len(payload), MAX_FRAME_PAYLOAD):
            self._write_frame(STDIN, payload[start : start + MAX_FRAME_PAYLOAD])

    def close_stdin(self) -> None:
        self._write_frame(STDIN, b"")

    def cancel(self) -> None:
        self._send_control({"cancel": True})

    def signal(self, name: str) -> None:
        self._send_control({"signal": name})

    def resize(self, cols: int, rows: int) -> None:
        self._send_control({"resize": {"cols": cols, "rows": rows}})

    def close(self) -> None:
        self.ended = True
        self._socket.close()

    def _send_control(self, control: dict[str, Any]) -> None:
        self._write_frame(CONTROL, json.dumps(control).encode())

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


def _parse_frame_json(payload: bytes, frame: str) -> Any:
    try:
        return json.loads(payload)
    except json.JSONDecodeError as error:
        raise EnclaveProtocolError(f"malformed {frame} frame: {error}") from None
