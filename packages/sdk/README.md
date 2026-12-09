# @enclave/sdk

TypeScript client for the Enclave v1 control API. Ships dual ESM + CJS builds
(`import` and `require` both work). See [CHANGELOG.md](CHANGELOG.md) for the
compatibility policy: protocol v1, semver with the pre-1.0 minor-break rule.

```ts
import { Enclave, SpawnedEnclave } from "@enclave/sdk";

const enc = await Enclave.connect({ socketPath: "/run/enclave/manager.sock" });

// Or connect with zero configuration: with no socketPath, connect() uses
// ENCLAVE_SOCKET, then the nearest enclave.toml ([connection] socket and
// [project] name, walking up from the working directory), then the default.
const auto = await Enclave.connect();

// Or start an ephemeral daemon that is stopped and removed on dispose:
await using spawned = await SpawnedEnclave.spawn();
const tmp = spawned.enclave;
const sandbox = enc.sandbox("devbox");
await sandbox.ensure({ suite: "bookworm" }); // EnsureResult: { value, changed, changes }
const ws = sandbox.workspace("app");
await ws.ensure({
  limits: { memoryMb: 1024 },
  workspaceDir: "./project",
});

const result = await ws.exec(["node", "--version"]);
console.log(result.stdout.toString(), result.exitCode);

await ws.files.write("/home/notes.md", Buffer.from("hello"));
console.log(await ws.files.list("/home"));

const copy = await ws.clone("app-copy");
const processes = await ws.processes({ tree: true });
await ws.killAllProcesses(1000);
await ws.cancelJob("job-id");

const lease = await enc.leases.acquire({ target: { sandbox: "devbox" }, ttlMs: 60_000 });
await enc.leases.release(lease.lease_id);

const template = await enc.templates.build({ sandbox: "devbox", workspace: "app", name: "node" });
await enc.templates.instantiate(template.name, template.version, {
  sandbox: "devbox",
  workspace: "app-copy",
});

const services = await enc.sandbox("devbox").services();
const history = await enc.projects.usageHistory("acme", { granularity: "day" });
await enc.sandbox("devbox").meshAdd("api", "db", 5432);

for await (const event of enc.events({ sandbox: "devbox" })) {
  console.log(event.type, event.data);
}

const stream = await ws.execStream(["sh", "-c", "echo start; sleep 2; echo done"]);
for await (const chunk of stream) {
  process.stdout.write(chunk.data);
}
const exit = await stream.result;
console.log(exit.exitCode);
```

`execStream` keeps the connection open, streams stdout and stderr while the command runs, accepts `stream.writeStdin(...)` / `stream.endStdin()`, and supports `stream.cancel()`. Pass `{ pty: true }` for an interactive shell or a command that needs a terminal; `stream.resize(cols, rows)` updates its window. `streamFile(path, { follow })`, `streamLogs({ follow, tail })`, and `streamStats({ intervalMs })` return framed streams with `meta`, `stdout`, `event`, and `exit` messages; data windows are replenished automatically as messages are consumed. Use `exec` for a buffered, scrubbed result.

Requirements: Node 18+, a running Enclave daemon, and access to its Unix socket. The SDK has no runtime dependencies.

## Setup commands and rootfs cache

`sandbox.execSetup(command, { cacheSetup, setupCommands, setupIndex })` runs one
setup command in the sandbox rootfs daemon-side (the same path Enclavefile
`setup` uses); `execSetupCommands([...])` runs a list in order. With
`cacheSetup`, results are recorded under a daemon-computed key from the
sandbox and the full command list, so repeats return `cached: true`.

`enclave.rootfs()` is host-local cache maintenance mirroring `enclave rootfs`:
`fetch({ url, suite })`, `import({ archive, suite })`, and
`export({ suite, output })` over `<state-dir>/sandboxes/rootfs-cache`, using
the system `tar`/`curl`. Import drops the cache index; the daemon rebuilds
its fingerprints on next ensure.

## Remote daemons

Pass `remote` to reach a daemon over TLS 1.3 instead of the Unix socket, with a client certificate, a bearer token, or both:

```ts
import fs from "node:fs";

const enc = await Enclave.connect({
  remote: {
    address: "build-01:7443",
    ca: fs.readFileSync("server-ca.pem"),
    cert: fs.readFileSync("client.pem"),
    key: fs.readFileSync("client-key.pem"),
    // token: process.env.ENCLAVE_TOKEN,
  },
});
```

Without a TLS listener, forward the remote socket over SSH. Establish one tunnel and share it; `await using` closes it:

```ts
import { Enclave, SshTunnel } from "@enclave/sdk";

await using tunnel = await SshTunnel.establish({
  destination: "deploy@build-01",
  remoteSocket: "/run/enclave/manager.sock",
});
const enc = await Enclave.connect({ socketPath: tunnel.path() });
```

## Network policy

Build a workspace policy from rule helpers and push it live; `enc.network` covers lists, learn, profiles, CA, layers, validate/explain, and log/summary/report:

```ts
import { allowRule, denyRule, workspaceBundle } from "@enclave/sdk";

const bundle = workspaceBundle(
  [allowRule(["github.com"]), denyRule(["*.tracker.example"])],
  { mode: "enforce" },
);
await ws.setNetwork(bundle);
console.log(await ws.network());
console.log(await enc.network.summary({ workspace: "app" }));
```

## Troubleshooting

Every failure is an `EnclaveError` with a stable `code`. Look the code up in [docs/errors.md](../../docs/errors.md) for its cause and fix, and pass the `operationId` to `enclave trace` for the phases, logs, and audit entries behind it.

## Unprivileged access

You do not need root to use the SDK against a daemon you can reach. Two
supported paths:

- **Socket group.** Point the daemon at a group with `--socket-group <name>`
  (the socket is then `0660` owned by that group). Add your user to the
  group, then `Enclave.connect({ socketPath })` as that user — no sudo, no
  CLI shell-outs.
- **TLS + token.** Enable the daemon's mTLS listener and pass
  `remote: { address, ca, cert, key, token }` (or the `ENCLAVE_TLS_*` /
  `ENCLAVE_TOKEN` environment variables). The token travels as a bearer
  token and can be scoped by the daemon's policy templates.

Discover what a given daemon supports with `await enc.capabilities()` —
feature flags for streaming, leases, templates, network policy depth,
mTLS, and more — before calling APIs that depend on them.
