"""Global network surface: lists, learn, profiles, CA, layers, reports."""


from __future__ import annotations

from ..frame_stream import FrameStream
from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _idempotency_key, _without_none

class Network:
    """Global network surface: lists, learn, profiles, CA, layers, reports."""
    def __init__(self, transport: Transport):
        self.transport = transport

    def list_catalog(self) -> dict[str, Any]:
        """List known lists."""
        return self.transport.request_json("GET", "/v1/network/lists")

    def list_show(self, name: str) -> dict[str, Any]:
        """Read one list with its versions and channels."""
        return self.transport.request_json("GET", f"/v1/network/lists/{segment(name)}")

    def list_create(
        self,
        name: str,
        text: str,
        format: str | None = None,
        strict: bool = False,
        feed: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a list from inline text."""
        return self.transport.request_json(
            "POST",
            "/v1/network/lists",
            _without_none(
                {"name": name, "format": format, "text": text, "strict": strict, "feed": feed}
            ),
            _idempotency_key(),
        )

    def list_update(
        self,
        name: str,
        text: str,
        format: str | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        """Append or remove entries, creating a version."""
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/versions",
            _without_none({"format": format, "text": text, "strict": strict}),
            _idempotency_key(),
        )

    def list_entries(
        self,
        name: str,
        add: list[str] | None = None,
        remove: list[str] | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        """Read entries of one version."""
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/entries",
            _without_none({"add": add, "remove": remove, "strict": strict}),
            _idempotency_key(),
        )

    def list_channel(self, name: str, channel: str, version: str) -> dict[str, Any]:
        """Point a channel at a version."""
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/channels",
            {"channel": channel, "version": version},
            _idempotency_key(),
        )

    def list_refresh(self, name: str | None = None) -> dict[str, Any]:
        """Refresh feed-backed lists now."""
        return self.transport.request_json(
            "POST",
            "/v1/network/lists/refresh",
            _without_none({"name": name}),
            _idempotency_key(),
        )

    def list_delete(self, name: str, version: str | None = None) -> dict[str, Any]:
        """Delete a list or one version."""
        path = (
            f"/v1/network/lists/{segment(name)}/versions/{segment(version)}"
            if version is not None
            else f"/v1/network/lists/{segment(name)}"
        )
        return self.transport.request_json("DELETE", path, None, _idempotency_key())

    def learn_show(
        self,
        workspace: str,
        sandbox: str | None = None,
        top: int | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Show what one workspace was observed using."""
        return self.transport.request_json(
            "GET",
            "/v1/network/learn"
            + query({"workspace": workspace, "sandbox": sandbox, "top": top, "limit": limit}),
        )

    def learn_generate(
        self,
        workspace: str,
        sandbox: str | None = None,
        verdict: str | None = None,
        min_hits: int | None = None,
        top: int | None = None,
        limit: int | None = None,
        granularity: str | None = None,
        merge: int | None = None,
        exclude: list[str] | None = None,
    ) -> dict[str, Any]:
        """Generate candidate rules from observations."""
        return self.transport.request_json(
            "GET",
            "/v1/network/learn/generate"
            + query(
                {
                    "workspace": workspace,
                    "sandbox": sandbox,
                    "verdict": verdict,
                    "min_hits": min_hits,
                    "top": top,
                    "limit": limit,
                    "granularity": granularity,
                    "merge": merge,
                    "exclude": ",".join(exclude) if exclude else None,
                }
            ),
        )

    def profile_catalog(self) -> dict[str, Any]:
        """List saved profiles."""
        return self.transport.request_json("GET", "/v1/network/profiles")

    def profile_show(self, name: str) -> dict[str, Any]:
        """Read one profile."""
        return self.transport.request_json("GET", f"/v1/network/profiles/{segment(name)}")

    def profile_set(
        self,
        name: str,
        lists: list[dict[str, Any]],
        description: str | None = None,
    ) -> dict[str, Any]:
        """Save a profile under `name`."""
        return self.transport.request_json(
            "PUT",
            f"/v1/network/profiles/{segment(name)}",
            _without_none({"description": description, "lists": lists}),
            _idempotency_key(),
        )

    def profile_delete(self, name: str) -> dict[str, Any]:
        """Delete a profile."""
        return self.transport.request_json(
            "DELETE", f"/v1/network/profiles/{segment(name)}", None, _idempotency_key()
        )

    def ca_show(self, project: str = "default") -> dict[str, Any]:
        """Read the interception CA bundle and fingerprint."""
        return self.transport.request_json(
            "GET", "/v1/network/ca" + query({"project": project})
        )

    def ca_init(self, project: str = "default") -> dict[str, Any]:
        """Provision the interception CA."""
        return self.transport.request_json(
            "POST", "/v1/network/ca", {"project": project}, _idempotency_key()
        )

    def ca_rotate(self, project: str = "default") -> dict[str, Any]:
        """Rotate the interception CA."""
        return self.transport.request_json(
            "POST", "/v1/network/ca/rotate", {"project": project}, _idempotency_key()
        )

    def ca_status(self, project: str = "default") -> dict[str, Any]:
        """CA validity, issuer, and attachment state."""
        return self.transport.request_json(
            "GET", "/v1/network/ca/status" + query({"project": project})
        )

    def ca_attach(self, sandbox: str, workspace: str) -> dict[str, Any]:
        """Attach a workspace to the CA trust."""
        return self.transport.request_json(
            "POST",
            "/v1/network/ca/attach",
            {"sandbox": sandbox, "workspace": workspace},
            _idempotency_key(),
        )

    def ca_detach(self, sandbox: str, workspace: str) -> dict[str, Any]:
        """Detach a workspace from the CA trust."""
        return self.transport.request_json(
            "POST",
            "/v1/network/ca/detach",
            {"sandbox": sandbox, "workspace": workspace},
            _idempotency_key(),
        )

    def stream_log(
        self, sandbox: str | None = None, workspace: str | None = None
    ) -> FrameStream:
        """Stream framed network decision-log frames (daemon-wide or scoped)."""
        path = "/v1/network/log/stream" + query(
            {"sandbox": sandbox, "workspace": workspace}
        )
        sock, head, _ = self.transport.upgrade(path, method="GET")
        return FrameStream(sock, head, self.transport.peer)

    def stats(self) -> dict[str, Any]:
        """Daemon-wide network counters."""
        return self.transport.request_json("GET", "/v1/network/stats")

    def system_layer_show(self) -> dict[str, Any]:
        """Read the system governance layer."""
        return self.transport.request_json("GET", "/v1/network/layers/system")

    def system_layer_set(
        self,
        layer: dict[str, Any],
        reason: str | None = None,
        approved_by: int | None = None,
    ) -> dict[str, Any]:
        """Replace the system governance layer."""
        return self.transport.request_json(
            "PUT",
            "/v1/network/layers/system",
            _without_none({"layer": layer, "reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def system_layer_clear(
        self, reason: str | None = None, approved_by: int | None = None
    ) -> dict[str, Any]:
        """Clear the system governance layer."""
        return self.transport.request_json(
            "DELETE",
            "/v1/network/layers/system",
            _without_none({"reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def project_layer_show(self, project: str = "default") -> dict[str, Any]:
        """Read one project's governance layer."""
        return self.transport.request_json(
            "GET", "/v1/network/layers/project" + query({"project": project})
        )

    def project_layer_set(
        self, project: str, layer: dict[str, Any]
    ) -> dict[str, Any]:
        """Replace one project's governance layer."""
        return self.transport.request_json(
            "PUT",
            "/v1/network/layers/project" + query({"project": project}),
            {"layer": layer},
            _idempotency_key(),
        )

    def project_layer_clear(self, project: str = "default") -> dict[str, Any]:
        """Clear one project's governance layer."""
        return self.transport.request_json(
            "DELETE",
            "/v1/network/layers/project" + query({"project": project}),
            None,
            _idempotency_key(),
        )

    def validate(self, policy: dict[str, Any]) -> dict[str, Any]:
        """Check a policy without storing it."""
        return self.transport.request_json(
            "POST", "/v1/network/validate", {"policy": policy}, _idempotency_key()
        )

    def explain(
        self,
        policy: dict[str, Any],
        target: str,
        method: str | None = None,
        port: int | None = None,
        ip: str | None = None,
        tier: str | None = None,
    ) -> dict[str, Any]:
        """Explain one request against a policy."""
        return self.transport.request_json(
            "POST",
            "/v1/network/explain",
            _without_none(
                {
                    "policy": policy,
                    "target": target,
                    "method": method,
                    "port": port,
                    "ip": ip,
                    "tier": tier,
                }
            ),
            _idempotency_key(),
        )

    def log(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        verdict: str | None = None,
        name: str | None = None,
        since: str | None = None,
        since_seq: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Decision log entries with filters."""
        return self.transport.request_json(
            "GET",
            "/v1/network/log"
            + query(
                {
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "verdict": verdict,
                    "name": name,
                    "since": since,
                    "since_seq": since_seq,
                    "limit": limit,
                }
            ),
        )

    def summary(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        top: int | None = None,
    ) -> dict[str, Any]:
        """Aggregate decision counts."""
        return self.transport.request_json(
            "GET",
            "/v1/network/summary"
            + query({"sandbox": sandbox, "workspace": workspace, "top": top}),
        )

    def report(
        self,
        sandbox: str | None = None,
        workspace: str | None = None,
        since: str | None = None,
        top: int | None = None,
    ) -> dict[str, Any]:
        """Aggregate report over a window."""
        return self.transport.request_json(
            "GET",
            "/v1/network/report"
            + query(
                {"sandbox": sandbox, "workspace": workspace, "since": since, "top": top}
            ),
        )

    def list_diff(self, name: str, from_ref: str = "stable", to_ref: str = "stable"):
        """Diff two refs of one list."""
        return self.transport.request_json(
            "GET",
            f"/v1/network/lists/{segment(name)}/diff"
            + query({"from": from_ref, "to": to_ref}),
        )

    def list_rollback(
        self, name: str, version: str, channel: str | None = None
    ) -> dict[str, Any]:
        """Point a channel back at an older version."""
        return self.transport.request_json(
            "POST",
            f"/v1/network/lists/{segment(name)}/rollback",
            _without_none({"version": version, "channel": channel}),
            _idempotency_key(),
        )

    def presets(self) -> dict[str, Any]:
        """List shipped policy presets."""
        return self.transport.request_json("GET", "/v1/network/presets")

    def preset_show(self, name: str) -> dict[str, Any]:
        """Read one preset bundle."""
        return self.transport.request_json(
            "GET", f"/v1/network/presets/{segment(name)}"
        )

    def block(
        self,
        target: str,
        reason: str | None = None,
        approved_by: int | None = None,
    ) -> dict[str, Any]:
        """Deny a target now with an audit reason."""
        return self.transport.request_json(
            "POST",
            "/v1/network/block",
            _without_none({"target": target, "reason": reason, "approved_by": approved_by}),
            _idempotency_key(),
        )

    def feeds(self) -> dict[str, Any]:
        """List configured feeds and their state."""
        return self.transport.request_json("GET", "/v1/network/feeds")

    def feed_set(self, list: str, feed: dict[str, Any]) -> dict[str, Any]:
        """Attach a feed config to a list."""
        return self.transport.request_json(
            "POST",
            "/v1/network/feeds",
            {"list": list, "feed": feed},
            _idempotency_key(),
        )

    def ceiling_get(self, project: str = "default") -> dict[str, Any]:
        """Read a project's allow ceiling."""
        return self.transport.request_json(
            "GET", f"/v1/projects/{segment(project)}/ceiling"
        )

    def ceiling_set(
        self,
        project: str,
        denied_presets: list[str] | None = None,
        deny_default_allow: bool = False,
        allow_domains: list[str] | None = None,
        allow_cidrs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Set a project's allow ceiling."""
        return self.transport.request_json(
            "PUT",
            f"/v1/projects/{segment(project)}/ceiling",
            {
                "denied_presets": denied_presets or [],
                "deny_default_allow": deny_default_allow,
                "allow_domains": allow_domains or [],
                "allow_cidrs": allow_cidrs or [],
            },
            _idempotency_key(),
        )
