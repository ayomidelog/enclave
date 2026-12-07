from __future__ import annotations

import time

from ..errors import EnclaveError
from ..models import Operation
from ..transport import Transport, query, segment

from ._helpers import _operation

class Operations:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(
        self,
        limit: int | None = None,
        kind: str | None = None,
        state: str | None = None,
    ) -> list[Operation]:
        data = self.transport.request_json(
            "GET",
            "/v1/operations"
            + query({"limit": limit, "kind": kind, "state": state}),
        )
        return [_operation(item) for item in data]

    def get(self, operation_id: str) -> Operation:
        return _operation(
            self.transport.request_json(
                "GET", f"/v1/operations/{segment(operation_id)}"
            )
        )

    def cancel(self, operation_id: str) -> Operation:
        return _operation(
            self.transport.request_json(
                "POST", f"/v1/operations/{segment(operation_id)}/cancel"
            )
        )

    def wait_for(
        self,
        operation_id: str,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        on_progress=None,
    ) -> Operation:
        started = time.monotonic()
        seen = -1
        while True:
            operation = self.get(operation_id)
            if len(operation.phases) != seen:
                seen = len(operation.phases)
                if on_progress is not None:
                    on_progress(operation)
            if operation.state not in ("queued", "running"):
                return operation
            if time.monotonic() - started >= timeout:
                raise EnclaveError(
                    {
                        "code": "OPERATION_TIMEOUT",
                        "message": f"operation {operation_id} did not finish within {timeout} s",
                        "retryable": True,
                    },
                    operation_id,
                )
            time.sleep(poll_interval)

    def wait(self, operation_id: str, timeout_ms: int = 30_000) -> Operation:
        return _operation(
            self.transport.request_json(
                "GET",
                f"/v1/operations/{segment(operation_id)}/wait"
                + query({"timeout_ms": timeout_ms}),
            )
        )
