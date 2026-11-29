from __future__ import annotations

from typing import Any


class EnclaveError(Exception):
    def __init__(self, payload: dict[str, Any], operation_id: str | None = None):
        super().__init__(payload.get("message", "Enclave request failed"))
        self.code: str = payload.get("code", "INTERNAL")
        self.retryable: bool = bool(payload.get("retryable", False))
        self.retry_after_ms: int | None = payload.get("retry_after_ms")
        self.operation_id = operation_id
        self.details = payload.get("details")
        self.hint = payload.get("hint")


class EnclaveConnectionError(ConnectionError):
    def __init__(self, socket_path: str, cause: BaseException | None = None):
        super().__init__(f"cannot connect to the Enclave daemon at {socket_path}")
        self.socket_path = socket_path
        self.__cause__ = cause


class EnclaveProtocolError(Exception):
    pass


def is_retryable(error: BaseException) -> bool:
    return isinstance(error, EnclaveError) and error.retryable
