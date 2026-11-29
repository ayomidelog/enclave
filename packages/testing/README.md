# @enclave/testing

Ephemeral daemon fixtures for Node test runners.

```ts
import { test } from "node:test";
import { withEnclave } from "@enclave/testing";

test("runs the build", async () => {
  await withEnclave(async ({ client }) => {
    const ws = client.sandbox("tests").workspace("build");
    await ws.ensure({ workspaceDir: process.cwd() });
    const result = await ws.exec(["npm", "test"]);
    if (result.exitCode !== 0) throw new Error(result.stderr.toString());
  });
});
```

Each fixture creates a temporary state directory and socket, starts an
ephemeral daemon, and removes both on dispose. It needs a Linux host with root
access (or passwordless sudo), a running kernel with namespaces, OverlayFS, and
cgroup v2, and the `enclave` binary on `PATH` or in `ENCLAVE_BIN`.

`keepOnFailure` leaves the state directory and socket in place and prints their
location. The package is a thin layer over `@enclave/sdk`; test-runner-specific
helpers (Vitest, Jest, pytest) build on the same harness.
