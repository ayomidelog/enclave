# Runtime, preflight, and service management

## Runtime manager

Enclave can install itself side by side under a prefix (default `$ENCLAVE_RUNTIME_PREFIX` or `~/.enclave`):

```bash
enclave runtime install --version 3.0.0-pre
enclave runtime install --channel next
enclave runtime install --from ./enclave-linux-x86_64.tar.gz --version 3.0.0-pre
enclave runtime list
enclave runtime use 3.0.0-pre
enclave runtime path
enclave runtime verify
enclave runtime upgrade --dry-run
enclave runtime remove 3.0.0-pre
```

Release downloads use GitHub Releases and verify the published SHA-256 before extracting the enclave binary (and `enclave-netd` when the archive carries it). Installs are staged and renamed into place, and each version keeps a manifest with its hash and source. A local archive may carry a `<archive>.sha256` sidecar; without one, the local file is trusted and its binary hash is recorded for later `verify`.

Release installs always verify the detached `<archive>.minisig` sidecar before extraction: against `<prefix>/trust/release.pub` when an operator pins a key there (a private mirror pins its own), otherwise against the release key embedded in the binary. A missing signature, wrong key, or tampered archive aborts with `RUNTIME_VERIFICATION_FAILED`. A local file install verifies only when a `.minisig` sits beside the archive; without one the file is trusted as an explicit operator action.

## Release signing

Every release archive ships a minisign signature beside it. The public key is pinned at `packaging/release.pub`:

```text
untrusted comment: minisign public key 86F5C41498C72E9B
RWSbLseYFMT1htDAIURO6RAKBCfHpe5G5SpcrUzK/bB+qIBG2xkHvHKT
```

Verify a download with `minisign -V -m enclave-linux-x86_64.tar.gz -p packaging/release.pub`. `runtime install` verifies the same signature automatically against the embedded key; copy that file to `<prefix>/trust/release.pub` only to override it, for example to pin a mirror's key.

The secret key lives only in the `ENCLAVE_MINISIGN_KEY` repository secret, which the release workflow uses to sign. It was generated with `minisign -G -W` (no password, so CI can use it unattended) and must be backed up offline. To rotate: generate a new pair, replace the pinned public key, update the secret, and sign the next release with the new key; released binaries carry the key they were built with, so an older installer fails closed on archives signed by the new key until it is upgraded or re-pinned.

The current version is stored in `<prefix>/current`. Removing the current version requires `--force`.

## Host preflight

```bash
enclave doctor --host
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/host/preflight
```

The checklist covers kernel version, user namespaces, OverlayFS, cgroup v2, idmapped mounts, util-linux, iproute2, iptables backend, debootstrap, loop devices, state-directory access, and socket access. Each entry has `status`, `message`, optional `remediation`, and the capability it affects. Missing `debootstrap` is a warning because `cached_rootfs` remains available.

## systemd service

```bash
sudo enclave service install
sudo enclave service status
sudo enclave service logs --follow
sudo enclave service uninstall
enclave service print-unit          # render without installing
sudo enclave service setup-access --user alice
```

The unit runs `Type=notify`; the daemon sends `READY=1` after the socket listens and the state lock is held. It uses `/var/lib/enclave` for state, `/run/enclave/manager.sock` for the socket, `Delegate=yes`, and a stop timeout large enough for workspace teardown. `--socket-group GROUP` makes the socket `root:GROUP` mode `0660`; non-root callers also need policy grants for the actions they run.

With `service install --socket-activation`, systemd owns the socket and starts the daemon on the first client connection; the daemon adopts the passed descriptor instead of binding. The socket unit is also shipped for packages at `packaging/enclave.socket`.

Without systemd, `enclave daemon start` backgrounds the daemon by design (there is no `--detach` flag) with the same readiness wait via `--wait-secs`. OpenRC and runit hosts can supervise that command directly; the daemon needs no notification support to be supervised, only a supervisor that restarts it and a stop timeout that fits teardown.

## Ephemeral daemons

```bash
sudo enclave daemon start --ephemeral --state-dir /tmp/enclave-test
```

An ephemeral daemon starts from a fresh state directory and removes it when the daemon stops. It uses its own lock, socket, and pid file, so it never touches the shared daemon.
