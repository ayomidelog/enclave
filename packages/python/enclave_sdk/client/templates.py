"""Workspace template build, lookup, instantiate, and removal."""


from __future__ import annotations

from ..transport import Transport, query, segment
from typing import Any

from ._helpers import _idempotency_key

class Templates:
    """Workspace template build, lookup, instantiate, and removal."""
    def __init__(self, transport: Transport):
        self.transport = transport

    def list(self, scope: str | None = None) -> list[dict[str, Any]]:
        """List templates, optionally scoped."""
        return self.transport.request_json("GET", "/v1/templates" + query({"scope": scope}))

    def get(
        self, name: str, version: str, scope: str | None = None
    ) -> dict[str, Any]:
        """Read one template name and version."""
        return self.transport.request_json(
            "GET",
            f"/v1/templates/{segment(name)}/{segment(version)}" + query({"scope": scope}),
        )

    def build(
        self,
        sandbox: str,
        workspace: str,
        name: str,
        version: str = "1",
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Build a template from a workspace snapshot."""
        body: dict[str, Any] = {
            "sandbox": sandbox,
            "workspace": workspace,
            "name": name,
            "version": version,
        }
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates",
            body,
            idempotency_key or _idempotency_key(),
        )

    def build_file(
        self,
        sandbox: str,
        template: str,
        params: dict[str, Any] | None = None,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Build a template from a declarative TOML definition."""
        body: dict[str, Any] = {"sandbox": sandbox, "template": template}
        if params is not None:
            body["params"] = params
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/build",
            body,
            idempotency_key or _idempotency_key(),
        )

    def instantiate(
        self,
        name: str,
        version: str,
        sandbox: str,
        workspace: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a workspace from a template version."""
        body: dict[str, Any] = {"sandbox": sandbox, "workspace": workspace}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            f"/v1/templates/{segment(name)}/{segment(version)}/instantiate",
            body,
            idempotency_key or _idempotency_key(),
        )

    def remove(
        self, name: str, version: str, scope: str | None = None
    ) -> dict[str, Any]:
        """Remove a template version."""
        return self.transport.request_json(
            "DELETE",
            f"/v1/templates/{segment(name)}/{segment(version)}" + query({"scope": scope}),
            None,
            _idempotency_key(),
        )

    def export_template(
        self,
        name: str,
        version: str,
        output: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Export a template version to an archive file."""
        body: dict[str, Any] = {"output": output}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            f"/v1/templates/{segment(name)}/{segment(version)}/export",
            body,
            idempotency_key or _idempotency_key(),
        )

    def import_template(
        self,
        archive: str,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Import a template from an archive file."""
        body: dict[str, Any] = {"archive": archive}
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/import",
            body,
            idempotency_key or _idempotency_key(),
        )

    def fetch(
        self,
        url: str | None = None,
        git: str | None = None,
        rev: str | None = None,
        path: str | None = None,
        digest: str | None = None,
        scope: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Fetch a template from a URL or git source."""
        body: dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if git is not None:
            body["git"] = git
        if rev is not None:
            body["rev"] = rev
        if path is not None:
            body["path"] = path
        if digest is not None:
            body["digest"] = digest
        if scope is not None:
            body["scope"] = scope
        return self.transport.request_json(
            "POST",
            "/v1/templates/fetch",
            body,
            idempotency_key or _idempotency_key(),
        )
