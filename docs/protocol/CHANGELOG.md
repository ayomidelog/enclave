# Protocol changelog

## v1

- Initial HTTP/1.1 JSON control API over the daemon Unix socket.
- Response envelope with `schema_version`, `operation_id`, `data`, and typed `error`.
- Closed error-code set with HTTP status, retryability, and CLI exit mapping.
- Capability discovery document.
- Frame format for future streaming (`0x01`-`0x0A`).
- `GET /v1/projects/{name}/usage/history`: bucketed usage history (`from`, `to`, `granularity`).
- `GET /v1/sandboxes/{sandbox}/services`: discoverable sibling services.
- Policy rules gain optional `sandboxes` and `workspaces` scope lists.
- Plugin permissions gain `run_as_uid`, `run_as_gid`, `seccomp`, and `cpu_shares`.
- `GET`, `POST`, and `DELETE /v1/sandboxes/{sandbox}/mesh/links`: same-sandbox mesh link management.
- Daemon lifecycle: `POST /v1/daemon/stop`, `POST /v1/daemon/drain`, `POST /v1/daemon/log-level`, `GET /v1/daemon/startup-report`, `GET /v1/daemon/wait-ready` (additive).
- `GET /v1/metrics`: opt-in Prometheus endpoint (additive).
- Sandbox pause/resume and template export/import/fetch routes (additive).
- Snapshot export/import archive and GC routes (additive).
- `/v1/network/*` CA/list/layer surface and audit export (additive).
