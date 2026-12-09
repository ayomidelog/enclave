# ADR 0004: Per-workspace network policy on nftables with a DNS proxy

## Status

Accepted for the legacy per-workspace model. Amended in practice: workspaces carrying a domain-policy document (`netpolicy.json`) are enforced by the netd domain model instead (see [protocol index](../protocol/index.md)); workspaces without a document keep this legacy model unchanged.

## Context

Workspaces had fixed network-namespace isolation with no user-facing way to allowlist outbound destinations, expose inbound ports selectively, or control DNS.

## Decision

Each workspace carries a declarative policy (outbound default plus egress rules, ingress publish rules, DNS mode) enforced in its network namespace with nftables, falling back to iptables where nft is unavailable. FQDN rules resolve through a gateway DNS proxy shared by all workspaces, with per-workspace views keyed by source IP and short-lived rules bounded by answer TTL. Host-local, metadata, and daemon-socket access stay blocked regardless of policy unless the administrator enables an explicit override. Policy replacement is atomic: build the new ruleset, swap, and leave the old one in place on failure.

## Consequences

Operators get live-updating egress control without restarting workloads, at the cost of DNS-proxy complexity and a documented limitation: FQDN rules constrain well-behaved resolution paths, while direct-IP traffic is governed by CIDR rules and the default action. Untrusted workloads should use CIDR rules or the `none` preset.
