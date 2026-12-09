"""TTL leases plus connection-bound leases."""


from __future__ import annotations

from ..models import Lease, LeaseReleaseOutcome
from ..transport import Transport, segment
from typing import Any

from ._helpers import _idempotency_key, _lease, _lease_release_outcome, _without_none

class Leases:
    """TTL lease acquire, renew, release, and inspection."""
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self) -> list[Lease]:
        """List live leases."""
        return [
            _lease(item) for item in self.transport.request_json("GET", "/v1/leases")
        ]

    def get(self, lease_id: str) -> Lease:
        """Read one lease by id."""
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
        """Acquire a lease for a target with TTL and `on_release`."""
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
        """Extend a lease's TTL."""
        return _lease(
            self.transport.request_json(
                "POST",
                f"/v1/leases/{segment(lease_id)}/renew",
                {"ttl_ms": ttl_ms},
                _idempotency_key(),
            )
        )

    def reacquire(self, lease_id: str, ttl_ms: int = 60_000) -> Lease:
        """Reattach to an existing lease after reconnecting (renews it by id).

        Throws the daemon's 404 if the lease is already gone - acquire a
        fresh one instead in that case.
        """
        return self.renew(lease_id, ttl_ms)

    def release(self, lease_id: str) -> LeaseReleaseOutcome:
        """Release a lease, applying its `on_release` policy."""
        return _lease_release_outcome(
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
        """Acquire a lease bound to this connection; it drops on disconnect."""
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
        self._outcome: LeaseReleaseOutcome | None = None

    @property
    def lease_id(self) -> str:
        """This lease's id."""
        return self.lease.lease_id

    def renew(self, ttl_ms: int = 60_000) -> Lease:
        """Extend this lease (same connection binding retained)."""
        renewed = _lease(
            self.transport.request_json(
                "POST",
                f"/v1/leases/{segment(self.lease.lease_id)}/renew",
                {"ttl_ms": ttl_ms},
                _idempotency_key(),
            )
        )
        self.lease = renewed
        return renewed

    def release(self) -> LeaseReleaseOutcome:
        """Release the bound lease explicitly."""
        if self._released:
            if self._outcome is None:
                self._outcome = LeaseReleaseOutcome(
                    lease_id=self.lease_id, released=False, action="keep"
                )
            return self._outcome
        self._released = True
        try:
            self._outcome = _lease_release_outcome(
                self.transport.request_json(
                    "DELETE",
                    f"/v1/leases/{segment(self.lease_id)}",
                    None,
                    _idempotency_key(),
                )
            )
            return self._outcome
        finally:
            self._connection.close()

    def close(self) -> None:
        """Close the connection, releasing the lease."""
        if not self._released:
            self._released = True
            self._connection.close()

    def __enter__(self) -> "BoundLease":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
