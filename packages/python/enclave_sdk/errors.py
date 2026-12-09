from __future__ import annotations

import time
from typing import Any

from .generated import ErrorCode


class EnclaveError(Exception):
    def __init__(self, payload: dict[str, Any], operation_id: str | None = None):
        super().__init__(payload.get("message", "Enclave request failed"))
        self.code: ErrorCode = payload.get("code", "INTERNAL")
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


def with_retry(action, attempts: int = 3):
    """Run the action, retrying retryable failures with the hinted delay."""
    last_error: BaseException | None = None
    for attempt in range(attempts):
        try:
            return action()
        except EnclaveError as error:
            last_error = error
            if not error.retryable or attempt + 1 >= attempts:
                raise
            delay_ms = error.retry_after_ms
            time.sleep((delay_ms if delay_ms is not None else 100 * 2**attempt) / 1000)
    assert last_error is not None
    raise last_error
