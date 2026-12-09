# Roadmap

This roadmap focuses on the next practical steps for making Enclave more useful for day-to-day development without changing its core model of one shared sandbox rootfs with many isolated workspaces.

## Status

Everything from the target design is implemented: template inheritance, semver ranges, TOML builds, published-port source filtering, the gateway DNS proxy, wildcard FQDN rules, auto-snapshot policies, reflink clone copies with cgroup-freeze snapshots, service discovery (`<workspace>.<sandbox>.enclave` names plus the services listing), snapshot hardlinking with read-only sealing and copy-on-restore, plugin key removal, remote/archive installation, the sink/lifecycle hook families, per-plugin UID/cgroup/seccomp isolation, remote token and SSH-tunnel modes, and the chaos/soak/fuzz suites. There is no open near-term list; new work lands as issues, not as roadmap promises.

Two design lines are settled rather than pending:

- Cross-version matrices are out: this tree keeps no backward-compatibility window, so N/N-1 testing would assert promises the project refuses to make.
- The rootless profile verdict is no-go (see [Limitations](limitations.md)).

## Not planned

Rootless daemon/CLI operation, VM-style or hardware-backed isolation guarantees, and cross-platform support beyond Linux kernel primitives are not planned. See [Limitations](limitations.md).
