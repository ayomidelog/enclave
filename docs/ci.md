# CI and test fixtures

## GitHub Action

The repository root is a composite action:

```yaml
- uses: ayomidelog/enclave@v1
  with:
    version: latest
    ephemeral: true
    up: true
    workspace-directory: .
- run: sudo enclave --socket "$ENCLAVE_SOCKET" workspace exec devbox app -- npm test
```

The action downloads `enclave-linux-x86_64.tar.gz` and its SHA-256 from GitHub Releases, installs it under the runner temp directory, and starts an ephemeral daemon. `ENCLAVE_SOCKET` and `ENCLAVE_BIN` are exported to later steps. The daemon is started with `sudo`, so later commands that call it must run as root unless the host has been configured with socket-group access.

Inputs: `version`, `channel`, `prefix`, `preflight`, `cache-rootfs`, `cache-path`, `cache-key-suffix`, `start-daemon`, `ephemeral`, `up`, `workspace-directory`, `workspaces`, `sandbox-only`, `upload-logs-on-failure`, and `log-dir`. Outputs: `socket`, `binary`, and `state-dir`.

## Runner requirements

Enclave creates Linux namespaces, mounts, and cgroup scopes, so CI jobs need a privileged Linux runner:

- GitHub-hosted `ubuntu-latest` works. Container jobs and unprivileged self-hosted runners do not.
- Where namespaces are restricted, run on a self-hosted Linux host that grants them and pin the job to it with `runs-on`.
- Steps that talk to the daemon run under `sudo` unless the host already grants socket-group access (`sudo enclave service setup-access --user ...`).

## Preflight

With the default `preflight: true` the action runs `enclave doctor --host` after install and fails fast when the host cannot run workspaces. Set `preflight: false` only when a later step performs its own host checks.

## Template and rootfs caching

The daemon keeps its rootfs and template cache inside its state directory, which is ephemeral in CI, so the cacheable unit is exported archives:

- With the default `cache-rootfs: true` the action restores `<cache-path>/*.tar.gz` (default `~/.cache/enclave/rootfs`) through `actions/cache`, keyed by OS, `cache-key-suffix`, and a digest of the Enclavefile, then imports each archive with `enclave rootfs import --state-dir <state-dir>` before `up`.
- Populate the cache from a seeding job with `enclave rootfs export --state-dir <state-dir> --output <cache-path>/<digest>.tar.gz` (add `--suite <name>` or `--base` to select which cache entry to export). `actions/cache` saves the directory automatically when the job succeeds.

## Failure artifacts

With the default `upload-logs-on-failure: true` a failing job runs `enclave bug-report --output <log-dir>/bug-report.tar.gz` and uploads `<log-dir>` via `actions/upload-artifact` (7-day retention). The bundle contains `inspect`, `doctor`, preflight, and the daemon log tail.

## GitLab CI and Buildkite

`examples/gitlab-ci.enclave.example.yml` and `examples/buildkite.enclave.example.yml` mirror the action: verified install, `doctor --host` preflight, ephemeral daemon, digest-keyed rootfs restore, reconcile, test, `daemon stop`, and a `bug-report` bundle uploaded on failure. Both need a privileged Linux runner or agent (`enclave-privileged` tag/queue in the examples); Docker-based executors need privileged mode.

## Conformance fixtures

`conformance/v1` holds language-neutral request/response fixtures plus event stream steps. The reference runner replays them against an ephemeral daemon; an event step opens `/v1/events`, runs a trigger request on another connection, and reads until the captured operation id and finish event appear. The same suite runs in the privileged CI job.

## Supply-chain gate

The `supply-chain` CI job uses the pinned cargo-deny action for license, source, wildcard-dependency, and advisory policy, then runs cargo-audit against the RustSec database with a current toolchain. cargo-deny reads the advisory exceptions in `deny.toml` (reasons recorded there); cargo-audit ignores its subset via workflow flags, so the two exception lists are maintained separately. The control-plane model is in [threat-model.md](threat-model.md). Third-party workflow actions are pinned by commit, and checkout credentials are not persisted.

Release tags additionally produce a CycloneDX SBOM from the locked dependency graph, checksum it, and attach it to the GitHub release. The archive and SBOM receive a GitHub build-provenance attestation, and the archive receives an SBOM attestation; `gh attestation verify` checks those statements without a key to distribute. Every archive also ships a minisign signature that `runtime install` verifies against the embedded release key; an operator trust file at `<prefix>/trust/release.pub` overrides the key for private mirrors.

## Release process

One version everywhere: the tag, the Rust binary, the seven `@enclave/*` npm packages, and the `enclave-sdk` PyPI package all carry the same version. (The workspace crates keep independent versions and are not published.) To cut a release:

```bash
tools/release/bump-versions.sh 2.5.0
git commit -am "release: 2.5.0" && git tag v2.5.0 && git push origin v2.5.0
```

The release workflow refuses a tag whose tree disagrees with it, then builds and signs the archives, builds the deb and rpm, publishes the GitHub release, and finally publishes npm (needs the `NPM_TOKEN` automation secret) and PyPI (trusted publishing; the `enclave-sdk` project must list this repository as a trusted publisher). The npm tree keeps `file:` workspace links for local development; `tools/release/publish-npm.sh` rewrites them to the released range per package and restores the tree afterwards (`--dry-run` packs without publishing).

## Node fixtures

`@enclave/testing` creates a temporary state directory and socket, starts an ephemeral daemon, returns a connected SDK client, and removes both on dispose:

```ts
import { withEnclave } from "@enclave/testing";

await withEnclave(async ({ client }) => {
  const ws = client.sandbox("tests").workspace("run");
  await ws.ensure({ workspaceDir: process.cwd() });
  const result = await ws.exec(["npm", "test"]);
  if (result.exitCode !== 0) throw new Error(result.stderr.toString());
}, { keepOnFailure: true });
```

The fixture requires a Linux host with namespaces, OverlayFS, cgroup v2, and root or passwordless sudo. `ENCLAVE_BIN` overrides the binary lookup. Test runner adapters (Vitest, Jest, node:test from `@enclave/testing`; pytest from the Python SDK's pytest plugin) are built on the same harness.
