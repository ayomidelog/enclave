# @enclave/adapter-kit

Shared primitives for building Enclave client adapters: workspace pooling, per-conversation sessions, lease-bound execution, output truncation, tool-schema generation, cancellation bridging, and client-side safety helpers.

```ts
import { Enclave } from "@enclave/sdk";
import { WorkspacePool } from "@enclave/adapter-kit";

const enclave = await Enclave.connect();
const pool = new WorkspacePool({
  targetSize: 2,
  maxSize: 8,
  leases: enclave.leases,
  leaseTarget: (ws) => ({ sandbox: ws.sandboxName, workspace: ws.name }),
  create: async () => {
    const ws = enclave.sandbox("agents").workspace(`agent-${crypto.randomUUID()}`);
    await ws.ensure();
    return ws;
  },
  reset: (ws) => ws.snapshots.restore("clean"),
  destroy: (ws) => ws.delete(),
});
await pool.start();

const handle = await pool.checkout();
try {
  await handle.workspace.exec(["make", "test"], { cwd: "/home" });
} finally {
  await handle.release();
}
```

`SessionMapper` binds a stable `session_id` to one workspace with idle expiry and resume. `workspaceTools` generates the exec/file/snapshot tool definitions with JSON Schemas from one source, shared by the framework shims (the MCP server hand-defines its own tool list). `checkCommand`, `redactSecrets`, and `enforceOutputLimit` apply client-side safety as defense in depth behind daemon admission. `withAbort` bridges an `AbortSignal` onto operation cancellation, and `withLease` scopes work to a bound lease.
