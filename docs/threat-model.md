# Threat model

This document covers the Enclave control plane and its trust boundaries. It is separate from the workload-isolation guarantees and gaps in [security.md](security.md) and [limitations.md](limitations.md).

## Assets

- Workspace filesystems, snapshots, templates, and project state.
- Provider credentials in the daemon auth store and in running commands.
- The daemon control socket, TLS listener, registry, policy, audit chain, and operation journals.
- Host resources the daemon can name: mounts, loop devices, cgroups, network namespaces, interfaces, and firewall rules.
- Plugin artifacts, signing keys, and plugin data directories.

## Trust boundaries

| Boundary | Crossing |
|---|---|
| Client to daemon | Unix socket peer credentials, TLS client certificate, or bearer token, then UID policy and project roles |
| Daemon to workspace | Namespace helper, cgroup, mount, and network-policy enforcement |
| Daemon to plugin | Out-of-process JSON-RPC, manifest permissions, Landlock, seccomp, cgroup, rlimits, optional UID, signatures |
| Workspace to host network | Network namespace, iptables/nftables policy (domain policy and mesh require the nftables backend), published-port mapping |
| Host administrator to trust store | Root-owned plugin key and plugin directories |

The daemon is trusted with host root. A malicious host root or kernel is outside the model. Plugins run confined by default (seccomp deny filter, zeroed capabilities, own cgroup, Landlock, rlimits) and can opt into a separate UID; the remaining residual risks are documented in [limitations.md](limitations.md).

## Control plane

- **Spoofing.** Local callers are identified by `SO_PEERCRED`; TLS callers are identified by a client certificate verified against the configured CA or by a bearer token validated against a stored hash, both mapping to the same UID policy path as a local caller. Interactive sessions remain Unix-socket only.
- **Tampering.** Registry, policy, journal, and credential files are written through atomic replacement and advisory locks. State directories and sockets are owner-only unless a socket group is explicitly configured.
- **Elevation.** Project roles and the policy engine are checked before dispatch. Host-global actions such as policy editing, plugin trust changes, and wipe remain restricted. Drain rejects new mutations while allowing reads.
- **Replay.** Mutating idempotency keys are scoped to project, caller UID, method, path, and key, and retained for a bounded window. A different request under the same key is a conflict rather than a replay.
- **Denial of service.** Request classes have bounded queues and worker counts; request bodies, headers, helper output, logs, events, and stream credits are bounded; rate limits and project quotas apply before work is admitted.
- **Repudiation.** Mutating operations append to the audit chain, and lifecycle journals preserve operation phases and outcomes.

## Plugins

- Plugins are separate executables, so a crash or hang is isolated from the daemon. Calls have deadlines, restart backoff, and `fail_open`/`fail_closed` policy handling.
- A plugin sees only its artifact, system runtime paths, declared read/write paths, and its private data directory. Declared permissions and resource limits are validated at load time; unknown fields fail closed.
- When a trust-key directory exists, every plugin must have a valid Ed25519 signature over the artifact tree digest. State-local keys can be listed and revoked; system keys are host-managed.
- A plugin without a granted permission is denied at the RPC boundary, and the denial is recorded in the audit path.

## Credentials

- Tokens are stored in the state directory under a namespace, validated for owner and mode, injected as protected files, and scrubbed from captured and streamed output.
- Buffered exec can request named credentials for one command. The helper stages them in a private per-command directory and removes it when the command ends.
- Credentials are re-resolved for each command and periodically for open streams. Earlier output is not rewritten retroactively.
- Injected tokens and caller-supplied env/stdin values are scrubbed from captured output, session logs, and job records. A secret embedded literally in argv is recorded verbatim like shell history: argv alone gives the daemon nothing to match on, so secrets must travel the vault, env, or stdin instead. Daemon and helper argv never carry secret values. A scanner test asserts known sentinels absent from logs, audit, the operation journal, daemon/helper process arguments and environments, and crash dumps.

## Workspace and host

- Workspaces use user, PID, mount, network, and UTS namespaces; reduced capabilities; seccomp deny rules; read-only proc/sys paths; and a private network namespace with default host-local and metadata blocks.
- Storage is either a host-mounted directory or a quota-backed ext4 image. Snapshot and template writes are staged and committed atomically.
- Published ports are bound on the host by the daemon, not by a workspace process. Published-port source filtering is enforced at the publish proxy in both policy models.
- A kernel vulnerability or a host-root attacker can escape these boundaries; they are outside the product guarantee.

## Supply chain

- CI workflows pin third-party actions by commit (the actionlint container image is tag-pinned), use least-privilege permissions, and disable checkout credential persistence.
- `cargo-deny` gates licenses, sources, wildcard dependencies, and advisories. `cargo-audit` runs against the RustSec database with the same explicitly documented advisory exceptions as `deny.toml`.
- Plugin artifacts can be signed and verified. Runtime artifacts enforce their published SHA-256 and a detached Ed25519 signature: GitHub installs verify against the embedded release key (or an operator trust file) and refuse unsigned archives.
- Release tags publish signed archives with a CycloneDX SBOM and GitHub build-provenance and SBOM attestations.

## Remote access

TLS 1.3 serves the control plane and is byte-transparent for requests, events, and framed streams once the peer authenticates. Peers present a client certificate mapped to a UID, a bearer token minted locally and stored hashed, or either when both are configured; without a client CA the listener is token-only and never asks for a certificate. Token values travel in files and headers, never in argv, and audit entries carry the remote address and subject.

SSH tunnel mode forwards the daemon Unix socket over an OpenSSH connection, so the daemon authenticates the caller as the SSH user through peer credentials and no new listener exists to attack. Host-key verification stays strict by default; relaxing it is an explicit `--ssh-opt` the operator owns.
