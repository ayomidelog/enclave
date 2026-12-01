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

The action downloads `enclave-linux-x86_64.tar.gz` and its SHA-256 from GitHub
Releases, installs it under the runner temp directory, and starts an ephemeral
daemon. `ENCLAVE_SOCKET` and `ENCLAVE_BIN` are exported to later steps. The
daemon is started with `sudo`, so later commands that call it must run as root
unless the host has been configured with socket-group access.

Inputs: `version`, `channel`, `prefix`, `start-daemon`, `ephemeral`, `up`,
`workspace-directory`, `workspaces`, and `sandbox-only`.

## Conformance fixtures

`conformance/v1` holds language-neutral request/response fixtures plus event
stream steps. The reference runner replays them against an ephemeral daemon;
an event step opens `/v1/events`, runs a trigger request on another connection,
and reads until the captured operation id and finish event appear. The same
suite runs in the privileged CI job.

## Supply-chain gate

The `supply-chain` CI job uses the pinned cargo-deny action for license, source,
wildcard-dependency, and advisory policy, then runs cargo-audit against the
RustSec database with a current toolchain. Both gates read the advisory
exceptions in `deny.toml`; the reasons for each exception are recorded there and
the control-plane model is in [threat-model.md](threat-model.md). Third-party
workflow actions are pinned by commit, and checkout credentials are not
persisted.

Release tags additionally produce a CycloneDX SBOM from the locked dependency
graph, checksum it, and attach it to the GitHub release. The archive and SBOM
receive a GitHub build-provenance attestation, and the archive receives an SBOM
attestation; `gh attestation verify` checks those statements without a key to
distribute. Detached runtime signatures remain optional and are only enforced
when an administrator installs a pinned key.

## Node fixtures

`@enclave/testing` creates a temporary state directory and socket, starts an
ephemeral daemon, returns a connected SDK client, and removes both on dispose:

```ts
import { withEnclave } from "@enclave/testing";

await withEnclave(async ({ client }) => {
  const ws = client.sandbox("tests").workspace("run");
  await ws.ensure({ workspaceDir: process.cwd() });
  const result = await ws.exec(["npm", "test"]);
  if (result.exitCode !== 0) throw new Error(result.stderr.toString());
}, { keepOnFailure: true });
```

The fixture requires a Linux host with namespaces, OverlayFS, cgroup v2, and
root or passwordless sudo. `ENCLAVE_BIN` overrides the binary lookup. Test
runner adapters (Vitest, Jest, pytest) are built on the same harness.
