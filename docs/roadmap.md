# Roadmap

This roadmap focuses on the next practical steps for making Enclave more useful for day-to-day development without changing its core model of one shared sandbox rootfs with many isolated workspaces.

## Open items

Still open from the target design:

- Long-range usage history. Per-project live usage is available through
  `GET /v1/projects/{name}/usage`, and reference dashboards and alerts ship in
  `dashboards/`. Socket-group access and non-root
  daemon-client commands are available.
- Signed runtime assets (SHA-256 is enforced), package-manager artifacts, and zero-config connection files.
- Source filtering for published ports. Template inheritance, semver ranges, and TOML builds are implemented, as are the gateway DNS proxy, wildcard FQDN rules, auto-snapshot policies, reflink clone copies with cgroup-freeze snapshots, and the chaos/soak/fuzz suites. Cross-version matrices are out: this tree keeps no backward-compatibility window, so N/N-1 testing would assert promises the project refuses to make.
- Per-plugin UID/cgroup/seccomp isolation (Landlock filesystem isolation is implemented) and configurable weighted fair shares. Plugin key removal, remote/archive installation, and the sink/lifecycle hook families are implemented, as are remote token and SSH-tunnel modes; the rootless profile verdict is no-go (see Limitations).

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

