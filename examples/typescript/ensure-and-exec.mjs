import { SpawnedEnclave } from "@enclave/sdk";

const spawned = await SpawnedEnclave.spawn();
try {
  const enc = spawned.enclave;
  const ensured = await enc.sandbox("demo").ensure({ suite: "bookworm" });
  console.log("sandbox:", ensured.changed ? "created" : "existed");
  const ws = await enc.sandbox("demo").workspace("app").ensure({
    limits: { memoryMb: 512 },
    start: true,
    wait: { condition: "running" },
  });
  console.log("workspace:", ws.value.status);

  const workspace = enc.sandbox("demo").workspace("app");
  const result = await workspace.exec(["/bin/sh", "-c", "echo hello; pwd"], {
    cwd: "/home",
  });
  console.log("exit:", result.exitCode, result.stdout.toString().trim());

  await workspace.files.write("/home/notes.md", Buffer.from("hello"));
  console.log("files:", await workspace.files.list("/home"));

  const op = await enc.operations.list({ limit: 3 });
  console.log("recent operations:", op.length);
} finally {
  await spawned.dispose();
}
