"""Ensure a sandbox and workspace on a spawned daemon, then run a command."""

from enclave_sdk import SpawnedEnclave

with SpawnedEnclave.spawn() as spawned:
    enc = spawned.enclave
    ensured = enc.sandbox("demo").ensure(suite="bookworm")
    print("sandbox:", "created" if ensured.changed else "existed")
    workspace = enc.sandbox("demo").workspace("app").ensure(memory_mb=512)
    print("workspace:", workspace.value.status)

    ws = enc.sandbox("demo").workspace("app")
    result = ws.exec(["/bin/sh", "-c", "echo hello; pwd"], cwd="/home")
    print("exit:", result.exit_code, result.stdout.decode().strip())

    ws.files.write("/home/notes.md", b"hello")
    print("files:", ws.files.list("/home"))
