"""Project usage snapshots and long-range history."""


from __future__ import annotations

from typing import Any

from ..models import UsageBucket
from ..transport import Transport, query, segment

from ._helpers import _usage_bucket


class Projects:
    """Project usage snapshots and bucketed history queries."""

    def __init__(self, transport: Transport):
        self.transport = transport

    def usage(self, name: str) -> dict[str, Any]:
        """Current usage snapshot for a project."""
        return self.transport.request_json(
            "GET", f"/v1/projects/{segment(name)}/usage"
        )

    def usage_history(
        self,
        name: str,
        from_ts: str | None = None,
        to_ts: str | None = None,
        granularity: str | None = None,
    ) -> list[UsageBucket]:
        """Bucketed usage history for a project over `[from_ts, to_ts)`."""
        return [
            _usage_bucket(item)
            for item in self.transport.request_json(
                "GET",
                f"/v1/projects/{segment(name)}/usage/history"
                + query(
                    {"from": from_ts, "to": to_ts, "granularity": granularity}
                ),
            )
        ]
