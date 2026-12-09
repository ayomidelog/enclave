# Security

Enclave implements multiple layers of security hardening across privilege management, authorization, input validation, persistence, process safety, and filesystem operations.

## Threat Model

The control-plane, plugin, supply-chain, and remote-access boundaries are summarized in [threat-model.md](threat-model.md). The workload guarantees and non-goals below cover the guest-side boundary.

**Guarantees (what Enclave enforces):**

- Workspace runtimes execute inside dedicated user, PID, mount, network, and UTS namespaces.
- Workspace processes cannot see or signal processes in other workspaces (PID namespace).
- Workspace runtimes do not execute as host kernel root; user-namespace mappings place workspace root on subordinate host IDs. (A root-launched session with no usable subordinate plan runs without a user namespace instead; see Limitations.)
- Workspace filesystem writes are isolated to the workspace overlay or configured workspace source mount; the shared rootfs is not modified (OverlayFS upper/lower split).
- Workspace runtime mounts remount `/proc/sys` read-only after bootstrap and attempt to remount `/sys` read-only when the kernel allows it in the workspace's namespace model.
- Workspace runtime masks selected proc/sys paths that expose kernel-global information (`/proc/kallsyms`, `/proc/modules`, `/sys/module`, and similar paths).
- Workspace runtime capabilities are reduced and escape-oriented syscalls are blocked by a seccomp deny list.
- Workspace-to-workspace forwarding is blocked on the Enclave bridge by default.
- Direct workspace access to host-local services and the cloud metadata endpoint (`169.254.169.254`) is blocked by default.
- Resource consumption per workspace is bounded by rlimit and (where available) cgroup v2 limits.
- Daemon API access is restricted by a UID-based policy engine with deny-by-default support.
- Requests are rate-limited per-UID and globally to prevent abuse and resource exhaustion.
- Optional AppArmor/SELinux labels can be applied to workspace runtime helpers when configured on the host.

**Non-goals (what Enclave does not defend against):**

- A malicious root user on the host. Enclave trusts the host root.
- Unknown kernel vulnerabilities or a full VM-grade hardware isolation boundary.
- Untrusted sandbox setup commands. Setup still runs as root inside a `chroot`; a malicious setup script has root-level access within the sandbox rootfs during setup (see [Setup Command Security](#setup-command-security)).
- Automatically shipping AppArmor or SELinux host policies. Enclave can request a configured host profile/label, but the policy content itself is host-managed.
- Cross-host portability. Enclave relies on Linux-specific primitives and does not target other operating systems.

## Privilege Model

Operations that touch host state require root (`Internal`, `Auth`, `Rootfs`, `Service`, most of `Project`, and `Daemon` except `Status`). Other daemon-client commands work for non-root callers over a group socket with policy allowances; `help`, `--help`, `--version`, and `init` need neither. The daemon authenticates connecting clients by reading the peer UID from the Unix socket using `SO_PEERCRED`. This means:

- The daemon knows which user is making each request.
- UID-based policy rules can restrict what each user is allowed to do.
- No passwords or tokens are involved — authentication is kernel-enforced.

## Policy Engine

The policy engine evaluates authorization rules before every daemon action.

- Rules can be **per-UID** or **wildcard** (apply to all users).
- UID-specific rules override wildcard rules.
- **Deny always wins** within a rule group — if both an allow and deny rule match, the action is denied.
- The default policy (allow or deny) applies when no rules match.
- Rules can be **scoped** to sandboxes (`--sandbox`, repeatable, id or name) and workspaces (`--workspace`, repeatable, id, name, or `sandbox/workspace`). A scoped rule matches only requests for those resources, so one UID can manage one sandbox without broad access; scoped rules never match requests that name no sandbox.

**The policy is edited only by root.** `policy allow`, `policy deny`, `policy clear`, and `policy default` are restricted to uid 0 whatever the rules say, because authorizing them against the policy they edit is circular: a rule that allowed `policy.allow` would let its holder grant itself every other action. Reading the policy (`policy show`) is not restricted. The socket is the outer boundary — created `0600` owned by root by default, or `0660` with `--socket-group <group>`/`socket_group` for unprivileged client access under policy — and policy editing stays uid-0-only regardless, so the policy file is never the way around itself.

```bash
# Set default policy
enclave policy default deny

# Allow a specific user to create sandboxes
enclave policy allow --uid 1000 "sandbox.create"

# Deny all users from destroying sandboxes
enclave policy deny "sandbox.destroy"

# Let one UID run anything inside one sandbox, and one workspace elsewhere
enclave policy allow --uid 1000 "workspace.*" --sandbox devbox
enclave policy allow --uid 1000 "workspace.exec" --workspace prod/deployer

# View current rules
enclave policy show
```

## Input Validation

- **Debootstrap suite**: validated against a whitelist of known Debian releases.
- **Mirror URL**: must use `http://` or `https://` scheme. `file://` mirrors are rejected.
- **Sandbox and workspace names**: must be 1–63 characters, starting with an alphanumeric character, containing only alphanumerics, hyphens, and underscores. Dots and path separators are rejected.
- **Snapshot names**: validated for length, allowed characters, and path traversal (`..`) segments.
- **Workspace CWD**: restricted to the `/home` subtree with component-level validation. Paths outside `/home` are silently redirected to `/home`.

## Persistence Integrity

Registry and policy state files use atomic writes:

1. Write to a temporary file in the same directory.
2. `fsync` the temporary file to ensure data is on disk.
3. Rename the temporary file to the target path (atomic on POSIX).

Advisory file locking (`flock`) prevents concurrent writes from corrupting state.

## Process Safety

Workspace runtime tracks both the PID and the process start-time ticks (`/proc/<pid>/stat` field 22). This mitigates PID reuse TOCTOU races:

- Before sending signals (SIGTERM, SIGKILL), the daemon verifies the PID still belongs to the expected process by comparing start-time ticks.
- If the PID has been reused by a different process, the signal is not sent.
- Persistent command helpers record both their host PID and start time. A tracked job also records the helper's process group, so cancellation and TTL cleanup can reach inherited descendants without trusting a stale PID alone.
- Process-group signals verify the leader's identity before using the group. A missing identity is treated as dead rather than as permission to signal whatever now owns the number.
- Foreground command cleanup terminates descendants left in the helper's process group after the direct child exits. Work that should survive the request must use explicit background mode and has its own durable job record.

## Filesystem Hardening

- **Runtime directory**: checked for correct ownership and permissions on startup.
- **Socket validation**: the daemon socket is verified for ownership and mode before the CLI connects.
- **Symlink rejection**: snapshot copy operations reject symlinks that point outside the workspace boundary.
- **Workspace copy destination checks**: `workspace cp` rejects existing symlink components in either destination path before extraction, preventing a transfer from being redirected through a symlink.
- **Mount path canonicalization**: bind mount and overlay mount targets are canonicalized to prevent path confusion.
- **Sandbox boundary validation**: all paths derived from user input are validated to stay within the sandbox directory tree.
- **Path traversal guards**: `..` components are detected and rejected in snapshot names, workspace CWD, and other user-supplied paths.

## Resource Enforcement

Workspace and sandbox resource limits use a dual approach:

1. **rlimit (workspace-local)**: `cpu_seconds`, `memory_mb`, `max_procs`, and `max_open_files` are applied to the workspace session process via `prlimit` / `RLIMIT_*`. `memory_mb` is the one of these that can be changed on a running workspace, and changing it writes both layers: the cgroup is rewritten and the session process's `RLIMIT_AS` is moved with it, so a raised limit is usable without a restart. Only the soft limit is written, leaving the hard limit unlimited, so a limit can still be lowered and raised again afterwards.
2. **cgroup v2 (aggregate and steady-share)**: when the unified hierarchy is mounted at `/sys/fs/cgroup`, Enclave creates a sandbox parent cgroup plus per-workspace child cgroups and writes `memory.max`, `cpu.max`, and `pids.max`.

This split is intentional:

- `cpu_seconds` remains a CPU time budget (`RLIMIT_CPU`), not a steady CPU-share knob.
- `cpu_percent` maps to `cpu.max` and represents a percentage of total machine CPU capacity.
- sandbox `memory_mb`, `cpu_percent`, and `max_procs` are aggregate caps across all running workspaces in that sandbox.

When cgroup v2 is not available, Enclave still applies the workspace-local `RLIMIT_*` limits, but cgroup-only controls such as `cpu_percent` and aggregate sandbox limits cannot be enforced.

## Daemon Recovery

On startup, the daemon reconciles workspace state against the process table. Any workspace marked as `Running` whose session PID no longer exists (or whose start-time ticks do not match) is automatically transitioned to `Stopped`. This handles daemon crashes, host reboots, and OOM-killed workspace sessions without requiring manual cleanup.

A workspace left in a transitional state by an interrupted operation is resolved deterministically rather than guessed at: an interrupted start is rolled back and an interrupted stop is completed, and neither is resumed, because resuming a half-started runtime would adopt a process whose identity the record does not prove. A start whose own record was already written when the daemon died is the case where that identity *is* proved — the launch records the runtime PID, its start time, and its namespace references before it commits the registry — so the next daemon adopts that record and completes the start instead of rolling it back, and it still signals nothing on the strength of a PID alone. A stop and a destroy also verify the host before recording success — runtime PID and start time, cgroup, mounts, loop device, interface, firewall rules, namespace references, and files — so a recorded state is evidence rather than a claim. Nothing is deleted through a mount Enclave did not create, and a PID is only signalled when its start time, and where it exists its namespace inode, still match what was recorded.

The registry repair command (`enclave registry repair --strict`) can be used for deeper cleanup of stale on-disk state.

## Provider Credentials

A provider token is a credential Enclave holds on a user's behalf, so where it lives, who can reach it, and what happens to it when it is used are all part of the security model.

**A token belongs to a namespace.** `<state_dir>/auth/<provider>.token` is the shared namespace, which is what every workspace used before namespaces existed. `<state_dir>/auth/users/<user_id>/<provider>.token` is one user's. A workspace selects one with `owner`; a workspace with no `owner` reads the shared one. An owner with nothing stored gets nothing rather than falling back to the shared token, because the fallback would hand one user another user's credential.

**A token name is a file name.** It is a provider name or the slot an environment token derives, so the store holds one credential per name and no name can escape the namespace it is written into. The rule is the set of names that can be built into a path safely: lowercase ASCII letters, digits, `-`, and `_` as the first character only. `_` is a valid first character because the slot for an environment token is its name lowercased with `_` written as `-`, and a leading `_` is kept rather than written as `-` so that a slot never begins with `-`. A `_` anywhere else would be a second spelling of the same slot, which is a token that is stored and never injected.

**A token is encrypted at rest.** Each token file is sealed with a fresh random data key, wrapped by a key-encryption key from the local keyring (ChaCha20-Poly1305 envelope, `ENC1` format). The keyring is resolved from `ENCLAVE_AUTH_KEK`, a systemd credential, `ENCLAVE_AUTH_KEY_FILE`, or a generated key file *beside* the state directory — never inside it — so a backup or disk image of `<state_dir>` alone cannot recover credentials. The namespace and token name are bound as AEAD associated data: a file copied to another user's namespace or renamed fails to decrypt rather than resolving as someone else's credential. Legacy plaintext files upgrade in place on first load. Rotating the key (add a version, move `current`) leaves existing tokens readable; `enclave auth rewrap` re-seals them under the current version, resumably. Injection still requires plaintext at the daemon boundary by design — this protects the state directory at rest, not a value inside a live workspace (see Limitations).

**A token is checked before it is read.** The file must be a regular file, not a symlink, owned by the effective uid, mode `0600`, and a user's namespace directory must be `0700`. A symlink is refused rather than followed, because following one would read a file outside the namespace the caller asked for. The checks are the same ones the shared namespace has always had.

**A token value is only ever read from standard input.** `auth store` takes no flag for it, because an argument is visible in the process list to every user on the host and so is the environment of a running process. `auth list` prints provider names and dates and never a value.

**A token is scrubbed out of captured command output.** `workspace exec` returns the output of a command that may print a credential it holds — `env`, a failing request that echoes its headers, a script that logs what it was given. The daemon replaces every occurrence of each injected value with `[REDACTED]` before it returns that output, because the output travels further than the workspace does: into a terminal, a log, a CI job, a bug report. `--no-scrub` turns this off for debugging; the CLI warns on stderr when it is used on the direct (non-JSON) path. An interactive `workspace enter` session is not captured by anything that could scrub it, so it is not covered; neither is a command run with `--no-scrub`.

**The workspace's own command log is scrubbed whatever the caller asked for.** `workspace exec` appends the command, its exit status, and its output to the workspace's runtime log file. That copy is always redacted, including for a command run with `--no-scrub`, because a token written there would outlive the command and sit on disk in a file nothing scrubs later. `--no-scrub` therefore decides only what the caller is shown, not what is written down.

**A workspace's credentials are re-resolved before every command.** The files a workspace holds are rewritten from the store at the top of each daemon-run command, so revoking a token takes effect on the next command instead of the next restart, and a command is run with what the store holds now. A rewrite that fails fails the command rather than running it with a credential the store no longer has. The credentials that were written are also what the scrubber removes and what the audit records, so a command that resolved nothing records nothing.

**Every store, revoke, and inject is recorded.** `<state_dir>/auth/audit.log` is an append-only JSON-lines file, mode `0600`, fsynced on write. Each event names the action, the namespace, the provider, and the workspace. There is no field for the token value, so a value cannot reach the log by a caller filling one in, and the log can be read and shipped without handling a secret. An `inject` is written twice for one credential's life: once when the token enters the workspace at start, and once per command that runs with it. The second is recorded whether or not the value appeared in that command's output, because the credential was available to it either way.

## Request Limits

- **Per-project rate limiting**: request budgets are per (UID, project), so one project's flood cannot spend a sibling project's budget when both arrive under one UID. A separate global limit caps total requests across all callers, bounding abuse from any single UID creating many projects.
- **Maximum request size**: incoming JSON requests are limited in size to prevent memory exhaustion.

## Workspace Filesystem Exposure

Each workspace mounts `/home` from a workspace source directory:

- By default that source is the Enclave-managed `workspaces/<id>/fs/` mount target under the sandbox state tree.
- When a per-workspace disk quota is configured, that `fs/` mount target is backed by a loop-mounted `fs.img` ext4 image managed by Enclave.
- If `workspace_dir` / legacy `path` is configured, that host project directory is used instead.
- In both cases the mount is created as an **idmapped bind mount**, not a raw host bind mount. This preserves the hardened user-namespace model while still allowing workspace access to the selected source tree.

This means:

- Workspace processes have read/write access to the selected `/home` source tree only.
- The mount is scoped to that directory; it does not expose the full host filesystem.
- Writes inside the workspace still write back to the selected source directory.
- Ownership inside the mount is mediated by the idmap attached to that mount, rather than by direct host-root access.

If you mount a host project directory, treat that directory as shared development state. The workspace should not be considered an immutable snapshot of the host tree.

## Setup Command Security

Sandbox setup commands (the `setup` array in the Enclavefile) run as root inside a `chroot` of the sandbox rootfs. This means:

- Setup scripts have full root access within the chroot environment.
- A malicious or compromised setup command could modify any file in the sandbox rootfs.
- Setup does **not** use the hardened workspace runtime path. The seccomp, capability-drop, and namespace runtime protections described above apply to workspaces, not to the setup phase.

Only run setup commands from trusted sources. Treat the setup phase as equivalent to running a shell script as root on the sandbox filesystem.

## Product Scope

Enclave is designed for local Linux development isolation. It is not intended to provide VM-style isolation or to safely execute hostile multi-tenant workloads. For the full list of current product constraints, see [limitations.md](limitations.md).

## Recommendations

- Run the daemon as root with a restrictive policy (`enclave policy default deny`).
- Grant specific actions to specific UIDs as needed.
- Use `enclave registry repair --strict` periodically to clean up stale state.
- Keep the host kernel and `debootstrap` packages up to date.
- Ensure `/etc/subuid` and `/etc/subgid` are configured for the account that launches workspace sessions. When Enclave launches a workspace session as `root` (for example via `sudo enclave ...`), it prefers configured subordinate ID ranges; with no usable root-owned subordinate plan it launches without a user namespace rather than mapping root onto a single host ID.
- Use a host `mount` implementation that supports `X-mount.idmap` for workspace `/home` mounts.
- Verify that host networking allows Enclave to install its bridge firewall rules (host-local blocking, metadata blocking, and anti-spoofing checks).
- Only use trusted setup commands in Enclavefiles.
- On systems with cgroup v2, verify that the unified hierarchy is mounted for hard resource enforcement.
- If you enable AppArmor or SELinux options, verify that the corresponding host profile or label actually exists before starting the daemon.


## Remote mTLS

The optional TLS listener accepts TLS 1.3 only and authenticates clients by X.509 certificate (CN mapped to a UID with `--tls-principal CN=UID`), by bearer token (`ENCLAVE_TOKEN`), or either; with no client CA configured, token-only is the mode. The daemon then applies the same project roles and UID policy as for a local Unix-socket caller. There is no certificate revocation list yet; rotate the client CA, principal map, or token to retire a credential.

The TLS relay is byte-transparent after the handshake, so frame streams, event streams, and connection-bound leases are available over TLS. Handshakes are accepted serially with a bounded handshake timeout; a stalled TLS client can delay the next TLS connection until that timeout. Interactive `workspace enter` sessions remain Unix-socket only.

## Socket group access

The daemon socket is owner-only by default. `--socket-group GROUP` makes it `root:GROUP` mode `0660`; clients accept a group-writable socket only when the caller is a member of that group. Group membership grants connection access, not authorization: non-root callers still need policy grants for non-exempt actions. `enclave service setup-access --user NAME` creates the group and adds the user.
