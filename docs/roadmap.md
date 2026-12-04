# Roadmap

This roadmap focuses on the next practical steps for making Enclave more useful for day-to-day development without changing its core model of one shared sandbox rootfs with many isolated workspaces.

## Implementation status

Implemented in the current tree:

- Cargo workspace with `enclave-protocol` and `enclave-client`; generated JSON
  Schema and OpenAPI with a CI drift gate; a live v1 conformance suite with
  multi-step scenarios.
- v1 HTTP/JSON API over the Unix socket: typed envelopes, closed error codes,
  capability discovery, operations, idempotency, `ensure`, waits, events,
  files, project `up`/`down`, leases, processes, jobs, health, preflight, and
  audit.
- `--json`/`--porcelain`, stable exit codes, `--non-interactive`/`--yes`,
  `up` selectors, and `validate`.
- Runtime install/verify/upgrade, host preflight, systemd unit, and ephemeral
  daemons.
- TypeScript and Python SDKs with ensure, buffered exec, files, events, and
  typed errors; `@enclave/testing` ephemeral fixtures; composite GitHub
  Action.
- Snapshot-based workspace cloning, local workspace templates, snapshot
  verification/diffs, hash-chained audit logs, workspace network presets plus
  CIDR/port egress rules, a policy-hook plugin extension point, an MCP adapter,
  dedicated project daemons with global `--project` selection, framed
  streaming exec over `Upgrade: enclave-stream/1` with stdin, cancellation,
  PTY allocation, live terminal resize, framed file, log, and stats streams,
  and WINDOW-based credit flow control in the Rust, TypeScript, and Python
  clients, cooperative lifecycle-operation cancellation with a terminal
  `cancelled` journal state, connection-bound leases with disconnect release and
  `on_release` on expiry, exact-FQDN egress with sweep-based refresh, ingress
  source allow rules, out-of-process policy plugins with Landlock filesystem
  permissions, Ed25519 artifact signing, local plugin install/enable/disable/
  permissions/logs management, auth-provider plugins with permission-gated
  rotating credentials, storage-backend plugins for snapshot/template mirroring
  and restore, long-lived supervision with backoff and per-plugin failure policy,
  shared-daemon project roles with
  workspace/running-workspace/request and
  memory/disk/CPU/process quotas, snapshot and project-template quotas,
  equal-share fair queuing across project worker queues, live credential
  rotation for open exec/file/log streams, mutual TLS 1.3 with certificate-to-UID
  project authentication, per-project state roots for sandboxes, operations,
  templates, and audit chains, project-filtered sandboxes, workspaces, templates,
  operations, events, leases, and audit reads, and an opt-in Prometheus endpoint
  with documented operation, queue, workspace, audit, event, and plugin metrics.

Still open from the target design:

- Long-range usage history. Per-project live usage is available through
  `GET /v1/projects/{name}/usage`, and reference dashboards and alerts ship in
  `dashboards/`. Socket-group access and non-root
  daemon-client commands are available.
- Signed runtime assets (SHA-256 is enforced), package-manager artifacts, and
  zero-config connection files.
- Source filtering for published ports. Template inheritance, semver ranges,
  and TOML builds are implemented, as are the gateway DNS proxy, wildcard FQDN
  rules, auto-snapshot policies, reflink clone copies with cgroup-freeze
  snapshots, and the chaos/soak/fuzz suites. Cross-version matrices are out:
  this tree keeps no backward-compatibility window, so N/N-1 testing would
  assert promises the project refuses to make.
- Per-plugin UID/cgroup/seccomp isolation (Landlock filesystem isolation is
  implemented) and configurable weighted fair shares. Plugin key removal,
  remote/archive installation, and the sink/lifecycle hook families are
  implemented, as are remote token and SSH-tunnel modes; the rootless profile
  verdict is no-go (see Limitations).

## Near term

1. **Per-workspace and per-sandbox access control**
   - Extend the current UID-based policy engine with finer-grained ACLs.
   - Allow one UID to manage a specific sandbox or workspace without granting broad access.

2. **Better multi-workspace service discovery**
   - Add first-class naming or registration for workspace-to-workspace communication.
   - Reduce the need to manually track bridge IP addresses when several services run together.

## After that

3. **More efficient snapshot storage**
   - Improve on the current full-copy snapshot model to reduce disk usage and restore time.
   - Keep the existing snapshot commands and retention workflow simple.

## Not planned for v1.0

- Rootless daemon / CLI operation
- VM-style or hardware-backed isolation guarantees
- Cross-platform support beyond Linux kernel primitives

## Recently completed

- **Workspace lifecycle and capacity management**
  - Durable activity timestamps, an idle-stop and retention sweeper, explicit
    `keep_running` pins, and per-sandbox plus daemon-wide running-workspace caps.
  - Foreground and background command jobs with PID/start-time identity, process
    groups, status, exit codes, TTLs, cancellation, and descendant cleanup.
  - Daemon defaults for workspace CPU and process limits, with separate
    PID-namespace process counts and cgroup task counts.
  - `doctor` checks for idle workspaces, task-count pressure, and detached
    processes, with lease-checked idle repair.
- **Credentials that are not providers**
  - `env_tokens` accepts any well-formed variable name, so a workspace can hold a
    credential Enclave has no provider for. The value comes from the store slot
    the name derives (`NETFLIX_PASSWORD` reads `netflix-password`), which is what
    `auth store --provider netflix-password` writes.
  - A workspace's credentials are re-resolved and rewritten before every command
    run through the daemon, so a revocation takes effect on the next command
    rather than the next restart.
- **Per-user provider credentials**
  - Tokens live in a namespace: the state directory's shared one, or
    `auth/users/<user_id>/`. A workspace selects one with `owner`, and a workspace
    with no owner keeps the shared token it always had.
  - `auth store` provisions a token non-interactively, reading the value from
    standard input so it stays out of the shell history and the process list, and
    reporting its outcome in the exit status.
  - Every store, revoke, and inject is appended to a metadata-only audit log, and
    `workspace exec` scrubs injected token values out of the output it captures.
- **Lifecycle observability and recovery**
  - One operation id per lifecycle request, written to a durable journal with its
    target and phase, returned to the caller, and printed by mutating commands.
  - A cleanup certificate: stop and destroy verify the host afterwards and refuse to
    record success while a runtime, cgroup, mount, loop device, interface, rule, or
    file is still held.
  - Transitional lifecycle states with deterministic recovery: an interrupted start
    is rolled back and an interrupted stop is completed, never resumed, except for a
    start whose own record was already written, which the next daemon completes.
  - A published p50/p95/p99 lifecycle report taken with the release binary and the
    host it was measured on, with a per-tier benchmark for each lifecycle tier.
- **Host capability diagnostics**
  - `enclave doctor` reports overlayfs, idmapped mounts, cgroup v2 and its
    controllers, loop devices, the firewall, and netlink in one check, naming what is
    lost when one is missing.
  - It also inventories nested workspace cgroups, workspace networking, loop devices,
    orphan runtimes, and the operation journal.
- **Cleanup that proves itself**
  - `enclave doctor --repair` resolves an interrupted lifecycle transition rather than
    only reporting it.
  - Network and cgroup teardown retries transient kernel busy states and reports the
    attempt count, the delay, and the final errno.
  - Published-port connections are bounded per port and in total, so a connection
    flood is refused rather than exhausting threads.

- **Runtime repair and ownership safety**
  - Exclusive state-directory daemon locking with inspectable ownership metadata.
  - `enclave doctor --repair` for mount-first stale-state cleanup and registry reconciliation.
  - Idempotent sandbox and workspace destruction with dead-runtime namespace validation.
- **Host-to-workspace port publishing**
  - Explicit, opt-in TCP publishing from `127.0.0.1:HOST_PORT` on the host to a selected workspace port.
  - Supported through both `Enclavefile` `ports = [...]` declarations and `enclave workspace port ...` commands.
- **Large sandbox lifecycle performance**
  - Batch sandbox shutdown with parallel per-workspace cleanup.
  - Sandbox-local session-helper caching, user-namespace mode caching, host-network readiness caching, and collapsed veth/DNS setup for faster large-sandbox startup.
