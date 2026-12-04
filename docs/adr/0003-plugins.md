# ADR 0003: Out-of-process plugins over JSON-RPC

## Status

Accepted.

## Context

Ecosystem integrations (auth providers, policy hooks, storage, sinks)
would otherwise fork the daemon or link into it, coupling their crashes
and release cadence to the control plane.

## Decision

Daemon plugins are separate executables speaking versioned JSON-RPC 2.0
over a Unix socket or stdio, declared by a `plugin.toml` manifest and
granted permissions by the administrator. The daemon supervises them
(health checks, backoff restarts, per-call deadlines, circuit breaker) and
enforces permissions at the RPC boundary. Policy hooks fail closed by
default. In-process native plugins are explicitly out of scope; a WASM
hook runtime stays a future option, not a commitment.

## Consequences

A crashing plugin yields `PLUGIN_UNAVAILABLE`, never a daemon crash, and
plugins can be written in any language. The cost is process and RPC
overhead per hook call, which is why latency-critical pure policy stays
in the daemon itself.
