# Conformance fixtures

Each `v1/*.json` fixture is one HTTP request and the response properties every
v1 daemon must satisfy. Fixtures are language-neutral so SDKs can replay the
same cases against their own adapters.

Fields:

- `request.method`, `request.path`, `request.headers`, optional `request.body`
- `expect.status`
- `expect.json`: dotted property paths and their exact values

The Rust reference runner lives in `tests/integration/conformance.rs` and runs
the fixtures against a live ephemeral daemon. Destructive fixtures must create
and remove their own state.
