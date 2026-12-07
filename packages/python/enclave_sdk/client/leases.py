from __future__ import annotations

from ..models import Lease
from ..transport import Transport, segment
from typing import Any

from ._helpers import _idempotency_key, _lease, _without_none

class Leases:
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self) -> list[Lease]:
        return [
            _lease(item) for item in self.transport.request_json("GET", "/v1/leases")
        ]

    def get(self, lease_id: str) -> Lease:
        return _lease(
            self.transport.request_json(
                "GET", f"/v1/leases/{segment(lease_id)}"
            )
        )

    def acquire(
        self,
        target: dict[str, str] | None = None,
        holder: str | None = None,
        ttl_ms: int | None = None,
        on_release: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Lease:
        body = {
            "target": target,
            "holder": holder,
            "ttl_ms": ttl_ms,
            "on_release": on_release,
        }
        return _lease(
            self.transport.request_json(
                "POST",
                "/v1/leases",
                _without_none(body),
                idempotency_key or _idempotency_key(),
            )
        )

    def renew(self, lease_id: str, ttl_ms: int = 60_000) -> Lease:
        return _lease(
            self.transport.request_json(
                "POST",
                f"/v1/leases/{segment(lease_id)}/renew",
                {"ttl_ms": ttl_ms},
                _idempotency_key(),
            )
        )

    def release(self, lease_id: str) -> Lease:
        return _lease(
            self.transport.request_json(
                "DELETE",
                f"/v1/leases/{segment(lease_id)}",
                None,
                _idempotency_key(),
            )
        )

    def acquire_bound(
        self,
        target: dict[str, str] | None = None,
        holder: str | None = None,
        ttl_ms: int | None = None,
        on_release: dict[str, Any] | None = None,
    ) -> "BoundLease":
        body = _without_none(
            {
                "target": target,
                "holder": holder,
                "ttl_ms": ttl_ms,
                "on_release": on_release,
                "bind": True,
            }
        )
        lease, connection = self.transport.request_held("POST", "/v1/leases", body)
        return BoundLease(self.transport, _lease(lease), connection)


class BoundLease:
    """A lease held by an open connection; closing releases it."""

    def __init__(self, transport, lease: Lease, connection) -> None:
        self.transport = transport
        self.lease = lease
        self._connection = connection
        self._released = False

    @property
    def lease_id(self) -> str:
        return self.lease.lease_id

    def release(self) -> Lease:
        if self._released:
            return self.lease
        self._released = True
        try:
            return _lease(
                self.transport.request_json(
                    "DELETE",
                    f"/v1/leases/{segment(self.lease_id)}",
                    None,
                    _idempotency_key(),
                )
            )
        finally:
            self._connection.close()

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._connection.close()

    def __enter__(self) -> "BoundLease":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
