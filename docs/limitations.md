# Limitations

Enclave is intentionally scoped to local Linux development workflows. These are the current product limitations to plan around:

## Isolation and trust boundaries

- **Requires root**: the daemon and namespace setup require root privileges.
  The Phase 8 rootless verdict is no-go: a reduced user-namespace profile was
  spiked and cannot be built or tested where unprivileged id mapping is
  unavailable (AppArmor userns restriction, no newuidmap/newgidmap, no cgroup
  delegation), and the daemon's mounts, cgroups, firewall policy, loop-image
  disks, and idmapped mounts all assume privilege end to end. Cleanup and
  cancellation parity without those primitives is unproven, so rootless stays
  experimental and is not promoted. Revisit only with a host that delegates a
  cgroup subtree and permits id mapping, plus a userns session path, degraded
  feature discovery, and a passing `rootless_ok` conformance subset.
- **Not a VM boundary**: Enclave provides process-level isolation with Linux namespaces and OverlayFS. It does not provide hardware virtualization or protection from a malicious host root user.
- **Setup phase is weaker than runtime**: workspace runtime hardening uses user namespaces, seccomp, capability dropping, and read-only remounts, but sandbox setup commands still run as root in a plain `chroot`.
- **Host LSM policy content is external**: Enclave can request AppArmor or SELinux confinement for workspaces, but the actual host profiles/labels must already exist and are not shipped by Enclave.

## Networking and access control

- **TCP loopback publishing only**: v1 host access is limited to explicit `127.0.0.1` TCP publishes. UDP and non-loopback/public binds are not supported.
- **No first-class service networking**: workspaces share the Enclave bridge, but direct workspace-to-workspace forwarding is blocked by default. There is no built-in service discovery, service mesh, or allow-list workflow for selectively re-enabling cross-workspace traffic.
- **Ingress rules are netns-local (legacy model)**: `ingress` source rules are enforced by the workspace `ENCLAVE_INGRESS` chain. The host bridge guard still blocks direct host-to-workspace connections, and the published-port proxy enters through workspace loopback, so source rules do not currently filter published ports. Traffic that does reach the workspace interface is filtered as configured. (The new domain-policy model filters published ports at the proxy instead; see below.)
- **FQDN rules are IPv4 and need the proxy for wildcards (legacy model)**: allowed names resolve through one gateway DNS proxy shared by all workspaces (per-workspace views, not per-workspace proxies) and install as TTL-bounded IPv4 rules. Without the proxy, names resolve through the daemon host's resolver and refresh on the sweep, and wildcards cannot resolve at all. Direct-IP traffic is governed by CIDR rules and the default action. (The new model generates dual-stack rulesets with its own resolver; see below.)
- **Domain network policy is per workspace, not per UID**: a `netpolicy.json` document owns one workspace's enforcement. Workspaces without a document keep the legacy model byte-identically, and the two models refuse to mix on one workspace.
- **Domain policy envelope at N6**: N1 enforces DNS plus packets (T1/T2) with presets, ingress sources, rules/mode APIs, CLI, and Enclavefile support; N2 adds the transparent SNI/Host proxy (T3) with explicit mode, ECH/QUIC/no-SNI handling, block-page sinkhole, and per-workspace limits; N3 adds domain-aware lists (formats, versioned store, live enforcement), feeds with trust and guards, built-in DoH protection, list CRUD, learn aggregation, rule expiry, and named profiles; N4 adds per-request URL/method filtering (T4) with selective TLS interception, verified upstream origination, and CA trust provisioning; N5 adds the system governance layer, allow ceilings, live metrics, and typed SDKs; N6 adds latency budgets and a bounded soak. Concretely:
  - URL rules enforce on plaintext directly and on TLS through interception of https-URL hosts (minus `no_intercept`); direct-IP dials steer via static sets, and covered hosts judge against the URL projection. TLS without SNI cannot name a host, so it splices opaque past URL rules when CIDR-authorized (fail-open by necessity, logged at T3).
  - `expires_at` on rules and list entries is enforced (engine, name gate, nft, matcher), evaluated per stage; the compile report warns on already-lapsed rules.
  - DoH endpoints are blocked in enforce mode: static built-in networks install at apply and resolved answers (direct or CNAME-cloaked) feed the T1 doh sets; the built-in content evolves with the binary and takes no feed.
  - Manual list versions on feed-backed lists stand until the next accepted refresh supersedes them; prunes spare channel targets, exact pins, and the newest versions.
  - Profiles are daemon-store references: portable files (enclavefiles, templates) and offline commands reject bundles that name them; live daemons expand them at store, apply, repush, validate, and show time.
  - Same-generation pushes carry microsecond-apart channel resolutions; a channel move landing between two concurrent same-generation pushes resolves on the next refresh, apply, or move.
  - Blocklist mode cannot name a destination the client never resolves: hardcoded IPs and self-hosted resolvers on odd ports are stopped only by CIDR denies or allowlist mode (PRD residuals B1/B3/B4).
  - The positive IPv6-egress path (ruleset with v6 open plus AAAA answers inserted) is fixture-covered but has never run on a v6-capable host; this fleet is v4-only.
  - New-model documents on the legacy backend get proxy-side ingress filtering but no netns input chain; full ingress closure needs the nft backend.
  - Monitor and learn observe policy verdicts as `would_deny`, but hardcoded protections (DNS rebinding, suffix safety) still deny in every mode.
  - Policy lives in per-workspace document files, not the registry; the registry schema is unchanged.
  - SNI enforcement covers TCP 80/443 plus configured `tls_ports`; other TCP and allowed QUIC stay T1/T2-only, and ECH defaults fail-closed (`outer-sni-only` is weaker by design).
  - Explicit proxy variables inject into foreground exec only, not detached or streaming commands.
  - Custom `tls_ports` extras to host-local destinations stay host-dropped (the bridge hole covers 80/443); WAN ports forward normally.
  - In-process latency budgets hold (decisions p99 sub-35µs against 1ms, peeks/URL p99 sub-44µs against 500µs, pump relay p99 ~630µs against 5ms); the N2 sub-second splice smoke still guards dial-timeout regressions live.
  - Trust pull is operator-driven (`GET /v1/network/ca`, `network ca show`); nothing injects the CA into workspaces automatically.
  - Governance writes re-apply warn-only per workspace: a workspace whose merged bundle stops compiling keeps its previous enforcement and logs, rather than failing the layer write.
  - Metrics are process-lifetime: a netd respawn resets the counters (the shutdown flush logs the final snapshot).
  - Project and template layers stay rejected: workspaces carry no project identity to merge them against.
  - The `openapi.json` regen drops 28 live operations (pre-existing generator drift); its regen stays uncommitted until that generator is repaired.
- **Old-model ruleset replacement can leave stale sets behind**: the legacy applier flushes rather than destroying the table, and `flush` preserves sets and their elements. New-model installs destroy the table first and are unaffected. The legacy behavior is pre-existing, bounded to workspaces that never adopt a document, and intentionally unchanged.
- **A SIGKILLed daemon slows the next stops**: session helpers reparent to init and drain slower than the cgroup removal budget once the runtime dies, so the first stop after a crash can report busy cgroups. Stop converges on retry; graceful shutdown is unaffected.
- **Domain policy enforcement lapses nothing across restarts, but review and a full soak are outstanding**: `nft -f` applies transactionally (verified: a failing script leaves the previous table intact), daemon boot respawns `netd` and repushes every live document, and crash recovery is covered end to end. External adversarial review and a 24h soak have not been done; N6 ran a bounded three-run privileged soak instead, all green.
- **UID-based policy only**: the policy engine operates per-UID. Per-workspace or per-sandbox ACLs are not yet supported.
- **Shared projects share one daemon and registry**: role checks and filtered reads isolate projects, and each shared project owns a state root under `projects/<project>/` for sandboxes, operations, templates, and its audit chain. The `default` project keeps the legacy top-level paths. Registry, policy, jobs, rootfs cache, plugins, and the metrics endpoint remain host-global; plugins and metrics are available only in the default project. The `default` project keeps all-UID access until the first shared project is created; after that, root and explicit default members only.
- **Shared-project quotas are admission checks**: `max_workspaces`, `max_running_workspaces`, `max_requests_per_minute`, `max_memory_mb`, `max_disk_mb`, `max_cpu_percent`, `max_processes`, `max_snapshots`, and `max_templates` are checked before an operation starts. Resource caps sum declared workspace limits, not measured host usage, and concurrent creates, starts, snapshot builds, or template builds can race the same count. Request counters reset when the daemon restarts.
- **Remote TLS covers the control plane and streams**: the TLS 1.3 listener accepts a client certificate mapped to a UID, a bearer token, or either when both are configured, and reuses the project roles and UID policy. The relay is byte-transparent, so frame streams, server-sent events, and connection-bound leases work. Interactive `workspace enter` still uses the Unix socket, and SSH tunnel mode forwards the Unix socket instead of serving TLS. There is no certificate revocation list; rotate the CA or revoke the token instead.
- **Fair queuing is equal-share**: each worker pool admits at most half its workers to one project and rotates ready work between projects. It does not support configurable weights or preemption of already-running work; per-project queue depth is exposed through metrics.

## Credentials and command output

- **A token namespace scopes workspaces, not host users**: `owner` is a validated
  name, and Enclave does not check that it corresponds to a host user. The `auth`
  commands run as root and write whichever namespace they are told to, so the
  feature decides which credential a workspace is given, not who is allowed to
  provision one. Treat it as scoping between your own workspaces or agents, not as
  an isolation boundary between mutually untrusting host users.
- **Scrubbing covers captured exec output and exec/file/log streams**: the daemon
  replaces an injected token value in buffered `workspace exec` output and in
  streamed exec, file, and log bytes, including values split across frames. It
  does not cover an interactive `workspace enter` session, a command run with
  `--no-scrub`, a regular non-streaming file read, or anything a command writes
  somewhere else — its own log, or a network request. Open exec, file, and log
  streams re-resolve the workspace credentials at most once per second when they
  produce output, so values from a rotated token are redacted without reopening
  the stream. Bytes emitted before the refresh are not rewritten retroactively. A workspace holds the
  token and can always print it; scrubbing keeps it out of the paths that travel
  further than the workspace does, not out of the workspace.
- **A revoked credential is gone on the next daemon-run command, not everywhere**:
  the credentials a workspace holds are rewritten from the store at the top of
  every command the daemon runs, which is what makes `auth logout` immediate. A
  command run with `--no-scrub` takes the direct path and is not refreshed, and an
  interactive `workspace enter` session is not either, so both keep seeing the
  files the workspace was last given. Restart the workspace, or run any scrubbed
  command, to bring those up to date.
- **CLI `workspace exec` buffers, and does not forward standard input**: it runs
  the command through the daemon so the output can be scrubbed, which means
  output arrives when the command finishes rather than as it is written, and only
  the first 16 MiB of it is captured. The CLI does not forward standard input in
  this mode; the HTTP and SDK buffered exec calls accept inline stdin, and the
  framed stream accepts STDIN frames. Use `--no-scrub` for a CLI command that
  reads standard input, streams, needs a terminal, or writes more than the
  capture limit; the trade-off is that the output is then printed exactly as the
  command wrote it. The SDK and client streaming APIs do forward stdin and stream
  output, and
  `pty: true` allocates a controlling terminal with live resize, and framed
  file, log, and stats streams are available for authenticated workspaces; exec,
  file, and log streams scrub injected token values as frames are produced. All
  streams use WINDOW credit with a daemon-side initial window of 256 KiB and a
  4 MiB cap.
- **Provider scoping is per workspace, not per command**: workspace-declared
  credentials come from its own declaration and its owner's namespace. A buffered
  exec can add named, per-command secrets with `secrets: [{name, source}]`, but
  framed exec streams do not yet accept per-command secrets.
- **Auth-provider plugins source built-in providers only**: an auth plugin must
  declare one or more of `enclave`, `github`, or `npm` and grant
  `permissions.secrets_read` for each. It cannot add a new provider name or
  environment variable. Tokens are cached for the plugin's
  `expires_in_secs` (default 60, maximum 3600); a plugin failure or denied
  permission falls back to the stored token, and plugin processes still run with
  the daemon UID and Landlock rather than a per-plugin UID/cgroup/seccomp.
- **A token is replaced, not rotated**: storing a token again overwrites the file,
  and a workspace picks it up on its next command. There is no expiry and no
  overlap window where an old and a new value are both valid. Open streams retain
  the old value and add the replacement to their scrubber, so output from either
  value is redacted.

## Operation cancellation

- **Cancellation is cooperative and checkpoint-based**: `operation cancel` marks
  a running operation and the work stops at its next defined checkpoint. Starts
  check before launch and while a policy plugin runs; start, stop, and destroy
  operations check before their first host-side step. Snapshot create/restore,
  clone, template build/instantiate/remove, workspace and sandbox update/resize,
  network policy changes, and snapshot import check before their first mutation,
  and snapshot/clone/template/restore copies check between entries. Snapshot
  archive export checks while tar runs, removes its temporary archive, and only
  moves the finished file into place on success. Partial snapshot, clone, and
  template output is cleaned up or staged so a cancelled copy does not become
  visible. Once an operation passes its final checkpoint, including a
  multi-phase workspace update, it finishes normally rather than being
  interrupted.

## Workspace pause

- **Pause requires cgroup v2**: `workspace pause` freezes the workspace cgroup to
  stop every process without losing its state. A runtime without a freezable
  cgroup reports an error instead of pretending to pause. The daemon waits for the
  kernel to report the freeze and re-applies network policy when the workspace
  resumes. Published ports are withdrawn while paused and restored on resume.
  Paused workspaces still count against running-workspace capacity and resource
  usage. Stopping, destroying, or sandbox-wide stops thaw them first. Pause and
  resume are not crash-atomic: the cgroup action and the registry write are
  separate, so a daemon crash between them can leave a frozen runtime recorded as
  running, or a thawed runtime recorded as paused. Startup reconciliation treats
  paused records as owning a runtime, and stop/destroy repair the state.

## Draining

- **Drain is one-way until restart**: `POST /v1/daemon/drain` and
  `enclave daemon drain` stop accepting new mutations, but there is no un-drain
  endpoint. In-flight lifecycle operations are allowed to finish until
  `timeout_ms`, or are asked to cancel first with `cancel: true`; reads and
  health checks continue throughout.

## Events

- **Some defined event types are not emitted yet**: idle-stop,
  retention-destroy, port publish/close, cleanup-incomplete, operation, and
  state-change events are published. Operation-phase, resource-limit-hit, and
  network-denied events remain reserved.

## Health

- **Health checks are local and heuristic**: `/v1/health` reports the daemon
  state lock, socket, cgroup v2, free disk space, active operations, and a
  30-minute operation-age wedge signal. Worker queue depth and per-operation
  progress are not exposed yet, so `queues` is empty and a legitimately long
  operation can look stalled. Use operation logs and the journal for detail.

## Operations and logs

- **Per-operation logs are in memory and bounded**: the daemon keeps the most
  recent log lines for up to 256 operations (512 lines and 64 KiB per operation,
  8 MiB total). They are available through `GET /v1/operations/{id}/logs` and
  `enclave logs --operation <id>`, and they reset when the daemon restarts. The
  durable journal remains the source of truth for operation state and phases.
- **Metrics are opt-in and in memory**: `GET /v1/metrics` is hidden unless the
  daemon starts with `--metrics-enabled` or `metrics_enabled = true`. Counters
  and histograms reset on daemon restart; use the audit log and operation journal
  for durable history. Dashboards and usage accounting are not shipped.

## Leases

- **A bound lease holds a socket and a monitor thread**: `"bind": true` keeps the
  request connection open until the client closes it, so the daemon can release
  on disconnect or crash without a TTL guess. Bound leases ignore their TTL and
  last until the connection closes; a client that keeps the socket open while
  wedged keeps the lease. Each bound lease consumes one monitor thread and one
  Unix socket.
- **Expiry follows the sweep interval**: a TTL lease is removed and its
  `on_release` action starts on the next sweep, not at the exact millisecond the
  TTL ends. That can be up to `sweep_interval_secs` later.
- **Disconnect and expiry apply the lease's policy**: if `on_release` names
  `stop`, `pause`, or `destroy`, losing the connection can stop or remove the
  target. Use `keep` when only exclusion is wanted.

## Plugins

- **Policy plugins are out-of-process and host-UID processes**: one-shot and
  long-lived plugins run in their own process group with a wall-clock timeout,
  `RLIMIT_AS`, `RLIMIT_NPROC`, and `RLIMIT_NOFILE`, plus `RLIMIT_CPU` for
  one-shot calls. Network access defaults to off, which uses an empty network
  namespace. Filesystem access uses Landlock ABI 3 (Linux 6.2+): system runtime
  paths and the artifact are read-only, the plugin data directory is writable,
  and declared read/write paths are allowlisted. The plugin still runs as the
  daemon UID, with no per-plugin UID, cgroup, or seccomp profile. Only the
  workspace-start policy hook exists; auth/storage/sink/lifecycle hooks,
  install/enable/disable commands, and configuration schemas are not
  implemented.
- **Storage plugins are a cache-backed backend**: snapshot and template list
  operations still read the local state directory. A missing snapshot/template
  is fetched from the first enabled storage plugin that declares the store, but
  metadata indexes, snapshot diff/export paths, and template list output remain
  local. The remote copy is deleted before the local copy; a plugin failure fails
  the operation rather than claiming the object is stored. Only one storage
  plugin is selected per store. If the plugin is disabled or removed, local GC
  and template removal have no backend to delete the remote copy, and workspace
  or project destruction does not currently enumerate remote snapshot/template
  keys; disable or uninstall a storage plugin only after draining its objects.
- **Plugin installation is local and directory-based**: `plugin install`
  accepts a local artifact directory or manifest, not a remote URL, registry, or
  archive. It rejects symlinks and special files, and the source tree is limited
  to 8192 files and 256 MiB. Enable/disable overrides and logs are state-local;
  logs rotate once at 1 MiB and there is no follow mode.
- **Signed artifacts are all-or-nothing per trust store**: when a plugin key
  directory exists, every discovered plugin must carry a valid Ed25519 signature
  over its whole artifact tree. There is no revocation list, key-rotation
  history, or permission for a single plugin to remain unsigned.
- **Plugin permission enforcement is fail-closed by default**: unknown
  permission fields, limits outside the documented ranges, missing executables,
  invalid signatures, timeouts, crashes, malformed responses, and unknown
  decisions return `PLUGIN_UNAVAILABLE` or `POLICY_DENIED`. `on_failure =
  "fail_open"` opts a policy plugin out of the execution-failure path; discovery
  and signature failures still fail closed.

## Storage and lifecycle

- **Idle stop and destroy are separate, and both are opt-in at the daemon level**: a running workspace is stopped only when the daemon has an idle window and the sweep is enabled; its files are then kept until a separately configured retention window expires. `keep_running` protects a workspace from idle stop and destroy-after retention deletion. An ordinary background job does not pin its workspace unless it was started with `keep_running` or the Enclavefile sets `run_keep_running`.
- **Capacity is enforced by refusing a start**: sandbox and daemon running-workspace caps count `starting` and `running` workspaces. At capacity a start returns a conflict; Enclave does not stop another workspace to make room.
- **Cancellation and foreground descendants are bounded by process groups**: `workspace cancel` signals a verified helper process group, and a foreground command reaps descendants that remain in that group. A process that creates a new session or process group is outside those guarantees and must be managed explicitly with the background-job model.
- **Copy-based snapshots**: snapshots are full directory copies. Use `enclave workspace snapshot-gc` to enforce retention and reclaim disk space.
- **Modern mount support required**: workspace `/home` mounts now rely on idmapped bind mounts. Hosts must provide a kernel and `mount` implementation with `X-mount.idmap` support.
- **Mixed-ownership host trees are less predictable**: host-backed `workspace_dir` mounts work best when the project tree has a consistent owner/group at the root. Files owned by unrelated host IDs may appear as overflow IDs inside the workspace.
- **A memory limit is enforced in two places, and both are kept in step**: the cgroup `memory.max` and the workspace session process `RLIMIT_AS`. Changing the limit on a running workspace writes both, so a raise takes effect without a restart. On a host without cgroup v2 the rlimit is the only enforcement, and it is moved the same way, so the limit still changes on a running workspace; what is lost there is the aggregate sandbox cap and the `cpu_percent` share.
- **Per-workspace disk quota requires Enclave-managed workspace storage**: disk quota is supported only when Enclave manages the workspace filesystem itself. On quota-backed workspaces, `/home`, the workspace-private `/tmp`, and root OverlayFS copy-on-write data share that quota-backed filesystem. Host-backed `workspace_dir` / `path` mounts do not support enforced disk quotas. Temporary-directory reset is opt-in through `clear_tmp_on_restart = true`.
- **Managed `/tmp` is repaired by a workspace restart**: the workspace-private `/tmp` is a bind mount of a directory on the workspace filesystem, so it lives and dies with the runtime. `enclave doctor` checks that the mount still references a linked, writable directory and names the affected workspace if it does not; stopping and starting the workspace repairs it.
- **Workspace copy is a basic streaming transfer**: `enclave workspace cp` requires a running workspace and currently supports one host path and one `ws:/` workspace path. Transfers do not overwrite an existing destination entry. `--gzip` compresses directory transfers and `--progress` reports progress on stderr; glob expansion, resumable transfers, and parallel directory transfer are not supported.
- **The Enclave subnet is fixed**: the bridge is `enclave0` and the subnet is `10.200.0.0/24`. Enclave refuses to start on a host whose interfaces already use that subnet rather than choosing another, because the subnet is compiled into the shapes of the firewall rules Enclave compares against the host's rules to prove ownership. A configurable subnet would have to reach every one of those comparisons exactly, or ownership detection starts mis-attributing rules in both directions.
- **Address allocation is host-wide, but the bridge and subnet are not per-daemon**: a workspace address is chosen from the daemon's own registry plus the Enclave interfaces the host already has, so a second daemon with its own state directory cannot hand out an address the first daemon's workspace holds. What is still shared is the `enclave0` bridge and the `10.200.0.0/24` subnet: two daemons on one host put their workspaces on the same network, where they cannot reach each other (cross-workspace traffic is blocked) but do share a bridge. Run one daemon per host unless that sharing is what you want.
- **The published lifecycle numbers are one host's numbers**: `docs/lifecycle-report.md` carries the p50/p95/p99 of the release benchmark together with the kernel, CPU, filesystem, CPU count, and load average it was taken under. The validation host is shared, so the spread is wide and a run on a busy host reports a slower median than a run on an idle one. Compare the medians, and compare them against a run whose host metadata matches.
- **Repair requires daemon ownership**: `enclave doctor --repair` runs through the daemon and validates its state-directory lock. If the daemon is stopped, start it explicitly or use `enclave --start-daemon doctor --repair`.
- **Linux only**: Enclave depends on Linux namespace, mount, and networking primitives. macOS and Windows are not supported.

See [Roadmap](roadmap.md) for the features planned to address some of these gaps.
