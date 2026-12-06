"""New-model network policy document builders (§8 wire shape) and fixtures.

The daemon validates everything; these only shape well-formed requests.
"""

from __future__ import annotations

from typing import Any


def allow_rule(domains: list[str], **options: Any) -> dict[str, Any]:
    """One allow rule over `domains`, plus any rule fields (`ports`, `comment`, ...)."""
    return {"action": "allow", "domains": list(domains), **options}


def deny_rule(domains: list[str], **options: Any) -> dict[str, Any]:
    """One deny rule over `domains`, plus any rule fields."""
    return {"action": "deny", "domains": list(domains), **options}


def workspace_bundle(
    rules: list[dict[str, Any]],
    mode: str = "enforce",
    enforcement: str = "sni",
    default: str = "deny",
) -> dict[str, Any]:
    """A workspace-layer bundle holding `rules`."""
    return {
        "layers": {"workspace": {"default": default, "rules": list(rules)}},
        "mode": mode,
        "enforcement": enforcement,
    }


def example_bundle() -> dict[str, Any]:
    """A minimal fixture: deny by default with npm registry access."""
    return workspace_bundle(
        [
            allow_rule(
                ["registry.npmjs.org"],
                id="npm",
                ports=[443],
                comment="packages",
            )
        ]
    )
