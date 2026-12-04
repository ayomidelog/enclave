# Migrating to 3.0

3.0 removes the pre-v1 JSON transport: the CLI, SDKs, and daemon speak only
the v1 HTTP API. There is no compatibility shim; upgrade the daemon and all
of its clients together.

## Before upgrading

Run the check against the current daemon. It scans the audit chain for
requests that arrived without a client identity, which is what pre-v1
traffic looks like, grouped by action:

```sh
enclave migrate check
```

Every finding names a caller to upgrade first: an old CLI, SDK, or script
still sending newline JSON. Exit status is 0 when clean, 1 with findings.
`--since SEQ` scans only newer entries, and `--json` emits the report for
scripting. Run it in the default project to see host-wide history.

## What changed

- **Transport.** Newline-JSON requests get an HTTP 400 naming the removal.
  Upgrade the CLI and all SDKs with the daemon; mixed 2.x clients cannot
  talk to a 3.0 daemon.
- **`strict_cwd` defaults to `true`.** An unreachable exec working directory
  is now an error instead of a silent rewrite to `/home`. Pass an existing
  directory or opt out per call.
- **Wipe scope.** `wipe` and `workspace wipe` already defaulted to the
  current project; the host-wide behavior now requires `--all` explicitly
  (plus `--yes-i-mean-all` for sandboxes).
- **Text output is unstable for parsing.** Human-readable output may change
  without notice. Scripts must use `--json` (or its `--porcelain` alias).
- **`health` output.** `enclave health` now reports the checks-based shape
  with `state_dir`/`socket_path` instead of the legacy status object.
- **Audit spellings.** Doctor and shutdown entries use the legacy action
  vocabulary (`daemon.doctor`, `shutdown`); targets keep their legacy
  labels. Entries written before the upgrade keep theirs.
- **Unchanged JSON.** Exec, create, snapshot, and clone envelopes keep
  their shapes, so existing `--json` readers keep working.

## Upgrade steps

1. `enclave migrate check` on the running 2.x daemon; upgrade every caller
   it names.
2. Stop the daemon, install 3.0, start it.
3. `enclave doctor` and one create/exec/destroy cycle to confirm the new
   transport end to end.
