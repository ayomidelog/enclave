# ADR 0001: HTTP/JSON control protocol with a single envelope

## Status

Accepted.

## Context

Integrators drove Enclave by shelling out to the CLI and parsing human
text, which broke on every wording change and could not express errors,
idempotency, or progress.

## Decision

The daemon speaks HTTP/1.1 with JSON bodies over its Unix socket, under
`/v1/`. Every response — and every `--json` CLI output — uses one envelope
with `schema_version`, `ok`, `operation_id`, and either `data` or a typed
`error` from a closed, versioned code set. Long-lived work streams over
one framed binary upgrade; simple subscribers use server-sent events.

## Consequences

Clients debug with `curl --unix-socket` and match on stable codes instead
of substrings. The protocol crate owns the types and generates the JSON
Schema, OpenAPI, and SDK types, so the wire contract has one definition.
Binary framing stays minimal (one upgrade, credit-based flow control)
rather than adopting gRPC, keeping the debug story intact.
