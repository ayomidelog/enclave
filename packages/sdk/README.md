# @enclave/sdk

TypeScript client for the Enclave v1 control API.

```ts
import { Enclave, SpawnedEnclave } from "@enclave/sdk";

const enc = await Enclave.connect({ socketPath: "/run/enclave/manager.sock" });

// Or start an ephemeral daemon that is stopped and removed on dispose:
await using spawned = await SpawnedEnclave.spawn();
const tmp = spawned.enclave;
const sandbox = await enc.sandbox("devbox").ensure({ suite: "bookworm" });
const ws = await sandbox.workspace("app").ensure({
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

`execStream` keeps the connection open, streams stdout and stderr while the
command runs, accepts `stream.writeStdin(...)` / `stream.endStdin()`, and
supports `stream.cancel()`. Pass `{ pty: true }` for an interactive shell or a
command that needs a terminal; `stream.resize(cols, rows)` updates its window.
`streamFile(path, { follow })`, `streamLogs({ follow, tail })`, and
`streamStats({ intervalMs })` return framed streams with `meta`, `stdout`,
`event`, and `exit` messages; data windows are replenished automatically as
messages are consumed. Use `exec` for a buffered, scrubbed result.

Requirements: Node 18+, a running Enclave daemon, and access to its Unix
socket. The SDK has no runtime dependencies.
