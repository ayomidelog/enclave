# Enclave control protocol

The daemon exposes a versioned HTTP/1.1 JSON API over its Unix socket. The CLI,
Rust client, SDKs, and integrations are all clients of this protocol.

## Transport

- Unix domain socket, HTTP/1.1, UTF-8 JSON.
- Base path `/v1/`.
- Every request sends `Enclave-Protocol: 1` and `Enclave-Client: name/version`.
- Mutating requests may send `Idempotency-Key`.
- The connection is closed after one response until streaming upgrades land.

## Envelope

Success:

```json
{
  "schema_version": 1,
  "ok": true,
  "operation_id": "op_01J9Z3X8K2",
  "data": {}
}
```

Failure:

```json
{
  "schema_version": 1,
  "ok": false,
  "operation_id": "op_01J9Z3X8K2",
  "error": {
    "code": "WORKSPACE_STOPPED",
    "message": "workspace app in sandbox demo is stopped",
    "retryable": false,
    "details": { "sandbox": "demo", "workspace": "app", "state": "stopped" },
    "hint": "start the workspace or use ensure with wait=true"
  }
}
```

`message` and `hint` are human-readable and may change. `code`, `retryable`,
and documented `details` keys are contractual.

## Errors

The closed error set is defined in `crates/enclave-protocol/src/error.rs`. Each
code has a stable HTTP status, retryability default, CLI exit code, and
category. Unknown future codes are terminal and non-retryable for v1 clients.

## Versioning

Protocol v1 only accepts additive changes. Breaking changes require `/v2/`
served alongside v1. Capability discovery is the only supported way to detect
features. See [CHANGELOG.md](CHANGELOG.md).

## Schemas

`schemas/v1/` is generated from the Rust types:

```bash
make schemas
```

CI fails when the committed schemas differ from the generated output.
