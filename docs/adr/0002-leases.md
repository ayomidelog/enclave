# ADR 0002: Connection-bound leases with TTL fallback

## Status

Accepted.

## Context

Shared sandboxes were coordinated with PID-based owner-claim files and grace windows, which misfired when orchestrators crashed and could not distinguish a restart from a shutdown.

## Decision

A lease lives exactly as long as the control connection that holds it: the kernel closes the socket on client death, so abandonment needs no timers and `on_release` policy runs deterministically. Clients that cannot hold a connection (serverless handlers) use TTL leases with explicit renew, documented as best-effort. Restart versus shutdown is decided by lease adoption inside a `handoff_ms` window, not by a fixed guess.

## Consequences

Crash cleanup is a kernel guarantee rather than a polling heuristic. Teardown against a live lease fails (or waits) instead of racing the owner. The trade is that every durable claim needs either a held connection or active renewal; short-lived clients must pick the TTL form deliberately.
