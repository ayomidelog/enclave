# @enclave/sdk

TypeScript client for the Enclave v1 control API.

```ts
import { Enclave } from "@enclave/sdk";

const enc = await Enclave.connect({ socketPath: "/run/enclave/manager.sock" });
const sandbox = await enc.sandbox("devbox").ensure({ suite: "bookworm" });
const ws = await sandbox.workspace("app").ensure({
  limits: { memoryMb: 1024 },
  workspaceDir: "./project",
});

const result = await ws.exec(["node", "--version"]);
console.log(result.stdout.toString(), result.exitCode);

await ws.files.write("/home/notes.md", Buffer.from("hello"));
console.log(await ws.files.list("/home"));

for await (const event of enc.events({ sandbox: "devbox" })) {
  console.log(event.type, event.data);
}
```

Requirements: Node 18+, a running Enclave daemon, and access to its Unix
socket. The SDK has no runtime dependencies. Streaming exec is buffered in this
release; the wire frame format is reserved for the streaming upgrade.
