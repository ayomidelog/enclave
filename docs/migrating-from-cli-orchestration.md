# Migrating from CLI orchestration

If you drive Enclave by shelling out to the CLI today, this guide maps
each workaround to the API that replaces it. Migrate in any order; every
row is independently valuable.

## Privilege wrapping → socket group

Before: every call wrapped in `sudo -n`, with lost environment variables
and root-owned state.

```sh
sudo -n enclave workspace exec demo app -- node build.js
```

After: join the socket group once, then call as yourself.

```sh
enclave service setup-access   # as root, once per host
enclave workspace exec demo app -- node build.js
```

The daemon authenticates by kernel peer credentials; policy grants
capabilities per UID or group.

## Text parsing → typed envelopes

Before: strip ANSI, match substrings like `already running`, guess the
failure from prose.

After: `--json` emits one envelope per command, and the API returns the
same shape. Match on `error.code`, never on `message`.

```sh
enclave workspace ensure demo app --json | jq .error.code
```

The [error reference](errors.md) lists every code with its cause and fix.

## Polling loops → wait and events

Before: sleep-and-poll `workspace status` to separate starting, busy,
wedged, and absent.

After: `ensure` with `wait: running` converges and blocks until the
condition holds or the timeout lapses. For ongoing state, subscribe to
`GET /v1/events` and resume from the last `seq`.

## Owner-claim files → leases

Before: PID files and grace windows to serialize shared sandboxes, plus
detached helpers so teardown outlives your own shutdown.

After: hold a connection-bound lease with an `on_release` policy. A
crashed client drops the socket and the policy runs; no timers, no
helpers.

## File staging → file API

Before: helper scripts and `cp` without overwrite because stdin
forwarding was unreliable.

After: `PUT .../files` writes atomically with an explicit `overwrite`
flag, `POST .../cp` copies with `recursive` and `preserve_mode`, and
`exec` takes inline stdin for small payloads or a stream for the rest.

## Silent cwd rewriting → strict cwd

Before: commands silently ran in `/home` when the requested directory was
unreachable.

After: exec defaults to strict mode and rejects bad directories with
`INVALID_CWD` (naming the requested and effective paths). The response
always reports `effective_cwd`.
