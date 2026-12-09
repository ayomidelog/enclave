# Conformance fixtures

Each `v1/*.json` fixture is a multi-step scenario a v1 daemon must satisfy: `steps[]` of request steps (`request.method`, `request.path`, `request.headers`, optional `request.body`, answered against `expect.status` and `expect.json` dotted paths), event steps, and frame steps, with `capture` support for values produced by earlier steps. Fixtures are language-neutral so SDKs can replay the same cases against their own adapters.

The Rust reference runner lives in `tests/integration/conformance.rs` and runs the fixtures against a live ephemeral daemon. Destructive fixtures must create and remove their own state.

The SDK adapters replay the same fixtures: `packages/sdk/conformance/run.mjs` and `packages/python/conformance/run.py`, each taking `--socket` for a daemon whose state holds a `bookworm` cached rootfs (see `tests/integration/support/fixtures.rs` for the layout). Request steps go over raw sockets so fixture headers are honored exactly; frame steps go through each SDK's own exec stream. `tools/ci/sdk-conformance.sh` runs all three adapters (Rust example, TypeScript, Python) against fresh ephemeral daemons and fails on leftover mounts; CI runs it in the privileged job.
