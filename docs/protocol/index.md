# Enclave control protocol

The daemon exposes a versioned HTTP/1.1 JSON API over its Unix socket. The CLI, Rust client, SDKs, and integrations are all clients of this protocol.

## Transport

- Unix domain socket, HTTP/1.1, UTF-8 JSON.
- Base path `/v1/`.
- Every request sends `Enclave-Protocol: 1` and `Enclave-Client: name/version`.
- `Enclave-Project: name` selects a shared-daemon project; an absent header means the `default` project.
- Mutating requests may send `Idempotency-Key`.
- The connection is closed after one response unless the request upgrades it to a frame stream.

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

`message` and `hint` are human-readable and may change. `code`, `retryable`, and documented `details` keys are contractual.

## Errors

The closed error set is defined in `crates/enclave-protocol/src/error.rs`. Each code has a stable HTTP status, retryability default, CLI exit code, and category. Unknown future codes are terminal and non-retryable for v1 clients.

## Daemon lifecycle

`POST /v1/daemon/log-level` accepts `{"filter":"..."}` and reloads the daemon's runtime tracing filter. `POST /v1/daemon/stop` requests shutdown. `POST /v1/daemon/drain` sets the daemon to `draining`. Reads and health checks continue, new mutations return `DAEMON_DRAINING` with a retry hint, and `timeout_ms` bounds the wait for in-flight lifecycle operations. `cancel: true` requests cancellation before waiting. Drain is one-way until the daemon restarts; `GET /v1/daemon/health` reports `state: "draining"`.

The event stream publishes operation start, phase, and finish; sandbox and workspace state changes; workspace idle-stop and retention-destroy; port publish/close; cleanup incomplete; resource-limit-hit (memory OOM and pids for running workspaces, and disk quota failures); and stream-gap events, plus network-policy applied/failed, mode-changed, flows-revoked, list-updated/failed/shrink-held, enforcer unhealthy/recovered, CA-rotated, and rule-expired events, lease acquired/released/expired events, startup-repair, and daemon-state-changed. Network-denied events are emitted when the domain enforcer denies a flow.

## Health

`GET /v1/health` returns the daemon state and a typed checks list for the state lock, socket, cgroup v2, free disk space, active operations, reconciler, and cgroup slice. It also reports active operations, worker queue depth and capacity for the control, transfer, and exec classes, and two wedge signals: operation age, and a progress-based quiet window (`wedge_quiet`, default 30s). `/v1/health/live` and `/v1/health/ready` are the lightweight probe endpoints.

## Stats

`GET /v1/stats` returns aggregate resource information for the running workspaces visible to the caller: counts, processes and tasks, CPU, memory, network, block I/O, and the per-workspace `items`. `GET /v1/sandboxes/{sandbox}/stats` has the same shape for one sandbox. Per-workspace stats remain at `GET .../workspaces/{workspace}/stats`; the aggregate is a point-in-time sample, not a time series.

## Services

`GET /v1/sandboxes/{sandbox}/services` lists the sandbox's workspaces as discoverable services: stable `<workspace>.<sandbox>.enclave` names, status, bridge IPs, and published ports. Every running workspace resolves its running siblings by those names from a daemon-managed `/etc/hosts` block that start, stop, destroy, and daemon startup keep current; a name that stops resolving means the service is down. Resolution is local to the hosts file, so it works in every DNS mode and under any egress policy.

`GET`, `POST`, and `DELETE /v1/sandboxes/{sandbox}/mesh/links` manage mesh links: one directional flow each (`from` workspace may open `protocol` connections to `to` workspace on `port`, replies allowed back), same-sandbox only. Links need the nftables backend and compile only for running endpoints; the workspaces' own egress policies still apply on top.

## Lifecycle and ensure

`PUT /v1/sandboxes/{name}` and `PUT /v1/sandboxes/{name}/workspaces/{workspace}` converge to a desired state. `GET /v1/sandboxes/{name}/wait?condition=&timeout_ms=` and the matching workspace wait long-poll until a state is reached, including `absent`. `POST .../workspaces/{workspace}/pause` freezes the workspace runtime and withdraws its published ports; `POST .../resume` thaws it and restores them. An absent field is left alone, a present field is converged, and an explicit `null` removes a limit. Nested `limits` and `lifecycle` objects are accepted and flattened, and a network-only change updates the live policy. The response reports `changed` and the applied changes. Concurrent calls for the same missing workspace converge on one creation. A disk change to a running workspace returns `RESTART_REQUIRED` unless `allow_restart` is true. `wait: true` waits for the requested running or stopped state.

## Projects

`GET /v1/projects` lists projects visible to the caller, `POST /v1/projects` creates one in the default project, and `GET /v1/projects/{name}` and `GET /v1/projects/{name}/usage` read one project and its counts. `GET /v1/projects/{name}/usage/history?from=&to=&granularity=` returns bucketed history over `[from, to)` (RFC 3339, default last 24h; granularity `raw`, `minute`, `hour` (default), `day`; raw covers at most 24h). Samples are recorded every sweep and kept 30 days (`ENCLAVE_USAGE_HISTORY_DAYS`). Membership is
managed with `PUT /v1/projects/{name}/members/{uid}` (`{"role": "viewer" |
"operator" | "admin"}`) and `DELETE` on the same path. Cross-project resource
access returns `PROJECT_FORBIDDEN`. A project request-rate quota returns `RATE_LIMITED` with `retry_after_ms`. Workspace, disk, memory, CPU, process, snapshot, and template capacities return `WORKSPACE_AT_CAPACITY` before the operation starts.

## Operations

Every mutation returns an `operation_id`. `GET /v1/operations` lists the durable journal, `GET /v1/operations/{id}` reads one including its result or typed error code, `GET /v1/operations/{id}/logs` returns the structured daemon log lines captured for it, and `GET /v1/operations/{id}/wait?timeout_ms=` long-polls until it is terminal. A mutating lifecycle request may add `?async=true`; the daemon persists a `queued` record, starts the work on a background thread, and returns `202` with the operation. Streams, leases, and cancellation stay synchronous because they need the request connection or an already-running operation. `Idempotency-Key` scopes a key to `(project, caller UID, method, path, key)`; replay returns the original envelope and a different request under the same key returns `IDEMPOTENCY_CONFLICT`. Records are retained for 24 hours, and an expired key is treated as unused.

`POST /v1/operations/{id}/cancel` requests cooperative cancellation. It returns the current record and marks the journal phase `cancelling`; the operation then stops at its next cancellation point and becomes `cancelled`, or finishes normally when it has already passed the last point. The original request fails with `OPERATION_CANCELLED`, and the record keeps its phases and error.

## Metrics

`GET /v1/metrics` serves Prometheus text when the daemon was started with `--metrics-enabled` or `metrics_enabled = true`; otherwise it returns `PATH_NOT_FOUND`. The fixed metric names and labels are documented in [Metrics](../metrics.md).

## Events and files

`GET /v1/events?since=` streams server-sent events with monotonic `seq`. A gap is announced with a `stream_gap` event. Filters are `sandbox`, `workspace`, and `type`.

`GET .../files?path=/home/...` streams file bytes, or a directory as a tar archive with `&archive=tar` or `&archive=tar.gz`. `PUT` writes atomically and accepts `&max_bytes=`; a larger body returns `PAYLOAD_TOO_LARGE` and a quota-backed workspace that cannot fit the write returns `DISK_QUOTA_EXCEEDED` with `requested_bytes` and `remaining_bytes`. `GET .../ls?path=/home/...&recursive=` returns typed directory entries. Paths are confined to the workspace `/home` view.

Buffered `POST .../workspaces/{workspace}/exec` accepts a string-valued `env` object, `stdin: {"inline_base64": "..."}` and per-command secrets as `secrets: [{"name": "NPM_TOKEN", "source": "provider:npm"}]` (or `env:NAME`). The secret is resolved from the workspace owner's store for that command only, exposed under `name`, and scrubbed from captured output unless `scrub` is false. A buffered exec result includes `signal` when the command terminated from a signal. `strict_cwd: true` rejects a missing or out-of-view `cwd` with `INVALID_CWD` before running the command. Framed exec streams accept STDIN frames.

## Framed exec stream

`POST .../workspaces/{workspace}/exec/stream` with `Upgrade: enclave-stream/1` and `Connection: Upgrade` switches the connection to binary frames after the request body (`{"argv": [...], "cwd": "/home", "pty": false, "rows": 24, "cols": 80}`). The `101` response includes `Enclave-Job-Id` and `Enclave-Operation-Id`.

Each frame is one type byte, a big-endian `u32` payload length, and the payload; payloads are capped at 64 KiB. `META` carries JSON `job_id`, `sandbox_id`, `workspace_id`, `operation_id`, and `pty`. `STDOUT` and `STDERR` carry raw output as it is written. `EXIT` carries JSON `exit_code` and `duration_ms` and ends the stream. `ERROR` carries JSON `code` and `message`.

The client may send `STDIN` frames while reading; an empty `STDIN` is stdin EOF. `CONTROL` carries JSON `{"cancel": true}`, `{"signal": "SIGINT"}`, `{"close_stdin": true}`, or `{"resize": {"cols": 120, "rows": 40}}`. Cancel sends `SIGTERM` to the command process group, waits the configured grace window, then sends `SIGKILL`. A client that disconnects cancels the command unless it asked for a background job.

With `"pty": true`, the command runs as a session leader with a pseudo-terminal as stdin, stdout, stderr, and controlling terminal; `rows` and `cols` set the initial window size. `CONTROL` resize updates the terminal window and fails with an `ERROR` frame when the stream has no PTY.

### File, log, and stats streams

The same upgrade serves one-way streams:

- `GET .../files/stream?path=/home/file&follow=false&offset=0` sends a `META` frame with `stream="file"` and then the bytes in `STDOUT` frames. With `follow=true`, EOF is polled and newly appended bytes are sent until the client cancels or disconnects.
- `GET .../logs/stream?follow=true&tail=N` sends log bytes in `STDOUT` frames. `META` carries `offset`, `stream_id`, and `reset`; a reset tells the client to replace what it has. Polling continues while `follow=true`.
- `GET .../stats/stream?interval_ms=1000` sends `EVENT` frames whose payload is the workspace stats JSON, once per interval, until cancelled.

All three use the same `CONTROL` cancel frame and the same `EXIT` frame when they end. `META` is sent before the first data frame. For a workspace with injected credentials, exec, file, and log frames are scrubbed of the current token values before they are sent; a value split across frames is replaced once complete.

Data frames are credit-controlled. A `WINDOW` frame carries a four-byte big-endian byte count that grants the server permission to send that many more payload bytes. The daemon starts with a 256 KiB window and caps outstanding credit at 4 MiB. Clients grant credit after consuming data; `META`, `EXIT`, `ERROR`, and `PING` frames do not consume credit. A client that stops granting window causes the producer to block with at most one frame of buffered data.

## Processes, jobs, and leases

`GET .../processes` returns namespace PIDs with their host PID, parent, group, command, age, CPU, RSS, thread count, and tracked job. `POST .../processes/{pid}` returns one process, `.../processes?detached=&tree=` filters and nests the list, and `.../processes/kill-all` sends `TERM`, waits `grace_ms`, then sends `KILL` to every process except the workspace init. `.../processes/{pid}/signal` accepts a whitelisted signal, and `POST .../processes/{pid}/kill` sends `SIGKILL`. `GET .../jobs` lists durable commands; `POST .../jobs/{id}/cancel` signals the tracked process group.

`POST /v1/leases` acquires a TTL lease on a sandbox or workspace. A live lease blocks stop and destroy with `SANDBOX_BUSY`. `DELETE /v1/leases/{id}` releases it and applies `on_release` (`keep`, `stop`, `pause`, `destroy`, optionally `if_last`). `POST /v1/leases/{id}/renew` extends the TTL.

Add `"bind": true` to keep the lease tied to the acquiring connection. The response uses `Connection: keep-alive`; the daemon holds the lease until the client closes the socket (including a crash), ignoring the TTL, then applies the same `on_release` policy. The Rust client exposes this as a `BoundLease`, which keeps the connection open until it is dropped or explicitly released. TTL leases remain available for clients that cannot hold a connection; their expiry also applies `on_release` on the next sweep.

## Network policy

`GET/PUT .../workspaces/{workspace}/network` reads and replaces a workspace policy. `default` is `allow` or `deny`; `egress` rules carry `action`, `to` CIDRs or exact FQDNs, and optional `ports`/`protocol`. FQDN destinations are resolved through the daemon's host resolver when the policy is applied and refreshed on the sweep; only IPv4 addresses are installed. `ingress` is a list of allow rules with `from` IP/CIDR sources and optional `ports`/`protocol`; a non-empty list installs an `ENCLAVE_INGRESS` chain and drops anything not matched, after allowing loopback and established connections. Published ports are proxied by the daemon, so the same `from`/`ports`/`protocol` rules also filter the original peer before a connection is proxied; rules match the workspace-side port and TCP traffic. The daemon applies the policy inside the workspace network namespace, including live updates.

A workspace can instead carry a domain policy document (`netpolicy.json`), which replaces the legacy model for that workspace; the two refuse to mix. Documents hold domain/CIDR/URL rules with `enforce`, `monitor`, or `learn` mode, expiry, and rule ids, enforced across DNS, packets, SNI/Host, and (for URL rules) request paths. `.../network/rules` adds rules, `.../network/rules/{id}` removes one, `.../network/mode` switches modes, `.../network/validate` and `.../network/explain` check a candidate or request without storing, and `.../network/monitor` toggles relay-everything observation. `.../network/summary` and `.../network/log` (plus `/stream` follow) read the workspace's decisions; named profiles save and reuse bundles via `.../network/profile/{name}`.

The global `/v1/network/*` surface backs the documents: versioned lists with channels, entries, diff, and rollback; signed feeds with floor/ceiling guards; presets; governance layers (system/project); per-project ceilings; a CA for selective TLS interception (`ca`, `ca/status`, `ca/rotate`, `ca/attach`, `ca/detach`); learn aggregation and candidate generation (`learn`, `learn/generate`); and daemon-wide `stats`, `log`, `summary`, and `report`.

## Snapshots and clone

`GET .../snapshots` lists snapshots, `POST .../snapshots` creates one, `DELETE .../snapshots/{name}` removes one, `GET .../snapshots/{name}/verify` recomputes its tree digest, and `GET .../snapshots/diff?a=&b=` lists changed paths. A create request accepts `labels` (an object of strings), `keep`, and `ttl_secs`; `POST .../snapshots/gc` takes `keep` and `max_age_secs`. Garbage collection removes expired snapshots and then trims the oldest unpinned snapshots beyond `keep`, while `keep: true` snapshots are never removed by either rule. A workspace carries a `snapshot_policy` (`before_destroy`, `before_idle_stop`, `before_resize_shrink`) that creates an `auto-pre-*` snapshot before the corresponding operation. `POST .../clone` copies a workspace from a fresh or named snapshot; host-mounted project directories and published ports are not inherited.

## Templates

`GET /v1/templates` lists templates, `POST /v1/templates` builds one from a workspace snapshot, `POST /v1/templates/build` builds one from a declarative TOML body (`{sandbox, template}`), `POST /v1/templates/{name}/{version}/instantiate` creates a workspace from it, and `DELETE /v1/templates/{name}/{version}` removes it. A declarative build resolves `extends`, restores an optional template seed, runs the setup commands, records provenance, and stores the snapshot plus the resolved definition. A `{version}` path segment may be an exact stored version or a semver range such as `^1`; a range resolves to the highest stored semver version that matches, while a non-semver exact version is still accepted.

## Audit

Every mutating operation appends to a SHA-256 hash-chained audit log. `GET /v1/audit?since=&action=&actor=` lists entries and
`GET /v1/audit/verify` verifies the chain. `enclave audit list|verify` exposes the same surface.

## Versioning

Protocol v1 only accepts additive changes. Breaking changes require `/v2/` served alongside v1. Capability discovery is the only supported way to detect features. See [CHANGELOG.md](CHANGELOG.md).

## Schemas

`schemas/v1/` is generated from the Rust types:

```bash
make schemas
```

CI fails when the committed schemas differ from the generated output.
