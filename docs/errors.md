# Error reference

Generated from the protocol error enum (`make errors`); do not edit by hand.

Every failure carries `code`, `message`, `retryable`, and an `operation_id`.
Only `code`, `retryable`, and the documented `details` keys are contractual;
`message` and `hint` are human wording and may change. A retryable code means
the same request may succeed if repeated unchanged after `retry_after_ms`.
For any code, `enclave trace <operation_id>` shows the phases, logs, and
audit entries behind it.

## auth

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `PERMISSION_DENIED` | 403 | false | 6 | The caller lacks the capability in `details.required_capability`. Grant it in the project policy or run as an authorized UID. |
| `UNAUTHENTICATED` | 401 | false | 6 | No usable identity reached the daemon. Check the socket group, the client certificate, or the bearer token. |
| `POLICY_DENIED` | 403 | false | 6 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `PROJECT_FORBIDDEN` | 403 | false | 6 | The identity is known but has no role on this project. Add a membership with `project shared` or use a dedicated project daemon. |

## daemon

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `DAEMON_ABSENT` | 503 | true | 3 | No daemon is listening on the resolved socket. Start one (`enclave daemon start`) or fix the socket path. |
| `DAEMON_STARTING` | 503 | true | 3 | The daemon is still booting. Wait for readiness (`GET /v1/daemon/wait-ready`) instead of sleeping a fixed delay. |
| `DAEMON_BUSY` | 503 | true | 3 | The daemon is saturated. Back off per `retry_after_ms`, or drain the queue before retrying. |
| `DAEMON_DRAINING` | 503 | false | 3 | The daemon is draining and refuses new work. Retry against another daemon or wait for the drain to finish. |
| `DAEMON_WEDGED` | 503 | false | 1 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `STATE_LOCK_HELD` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `QUEUE_FULL` | 429 | true | 3 | The worker queue is full. Shed load client-side and retry with backoff; sustained saturation means the pool is undersized. |
| `RATE_LIMITED` | 429 | true | 3 | A rate limit fired. Honor `retry_after_ms`; if the limit is a project quota, raise it or slow the caller. |
| `RUNTIME_VERIFICATION_FAILED` | 500 | false | 1 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |

## exec

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `EXEC_TIMEOUT` | 504 | false | 7 | The command outran `timeout_ms` and its process group was killed. Raise the timeout or stream the command instead. |
| `EXEC_CANCELLED` | 499 | false | 1 | The exec was cancelled (client abort, connection loss, or explicit cancel). Partial output survives only on the streaming path. |
| `EXEC_OUTPUT_LIMIT` | 413 | false | 1 | Output exceeded `max_output_bytes`. Raise the cap or switch to a streaming exec, which pages output with flow control. |
| `PROCESS_NOT_FOUND` | 404 | false | 4 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `INVALID_CWD` | 400 | false | 2 | The requested working directory does not exist or is unreachable. `details.effective` shows where the daemon would have run. |
| `INVALID_SIGNAL` | 400 | false | 2 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |

## files

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `PATH_NOT_FOUND` | 404 | false | 4 | The file path does not exist in the workspace view. List the parent directory to confirm the spelling. |
| `PATH_EXISTS` | 409 | false | 5 | The destination already exists and `overwrite` is false. Retry with overwrite enabled to replace it. |
| `PATH_NOT_ALLOWED` | 403 | false | 6 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `NOT_A_DIRECTORY` | 400 | false | 2 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `DISK_QUOTA_EXCEEDED` | 507 | false | 1 | The write would exceed the workspace disk allocation. Free space, grow the allocation, or write elsewhere. |

## internal

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `CLEANUP_INCOMPLETE` | 500 | false | 9 | Teardown left residue. `details.recovery` lists it with the exact `doctor` invocation that clears it; the daemon also retries via the reconciler. |
| `INTERNAL` | 500 | false | 1 | An unexpected daemon error. Capture the `operation_id` with `enclave trace` and report it; retrying unchanged rarely helps. |

## network

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `NETWORK_POLICY_INVALID` | 400 | false | 2 | A rule failed validation; the error names the rule index. Fix the rule; the old ruleset stays in force. |
| `NETWORK_POLICY_UNSUPPORTED` | 501 | false | 1 | The host lacks the firewall backend the policy needs. Use a simpler preset or a host with nftables. |
| `NETWORK_POLICY_APPLY_FAILED` | 500 | false | 1 | The compiled ruleset did not apply; the previous ruleset is still in force and nothing partially applied. Fix the cause in `details` and retry. |
| `NETWORK_CEILING_EXCEEDED` | 403 | false | 2 | The change crosses an allow-ceiling a higher layer set. Narrow the domains or CIDRs to fit, or have the ceiling owner widen it. |
| `NETWORK_LIST_NOT_FOUND` | 404 | false | 4 | No list with that name exists in this project. List names with `network list` to confirm the spelling. |
| `NETWORK_LIST_FETCH_FAILED` | 502 | true | 3 | The feed fetch failed upstream; last-good stays installed. Retry once the feed recovers; sustained failures mean the URL or network needs attention. |
| `NETWORK_LIST_DIGEST_MISMATCH` | 422 | false | 2 | Fetched content did not match the pinned digest; last-good stays installed. Re-pin with the feed's published digest after verifying it out of band. |
| `NETWORK_LIST_CONFIRMATION_REQUIRED` | 409 | false | 5 | The change shrinks or replaces installed content. Repeat with explicit confirmation once the new version is reviewed. |
| `NETWORK_CA_UNAVAILABLE` | 503 | true | 3 | The interception CA is missing or unusable. Initialize it (`network ca init`) or repair the stored keys, then retry. |
| `NETWORK_MODE_FORBIDDEN` | 403 | false | 6 | Administration forbids that mode here. Use an allowed mode, or have the admin relax the mode governance. |
| `NETWORK_ENFORCER_UNAVAILABLE` | 503 | true | 3 | The DNS enforcer (`enclave-netd`) is not reachable. The supervisor is restarting it; retry shortly, and check `enclave doctor` if it persists. |

## operation

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `OPERATION_NOT_FOUND` | 404 | false | 4 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `OPERATION_TIMEOUT` | 504 | false | 7 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `OPERATION_DECLINED` | 412 | false | 8 | A confirmation was declined in non-interactive mode. Pass `--yes` (CLI) or confirm explicitly (API). |
| `OPERATION_IN_PROGRESS` | 409 | true | 3 | The same idempotency key is still running. Wait on the returned operation instead of issuing new work. |
| `OPERATION_CANCELLED` | 499 | false | 1 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `IDEMPOTENCY_CONFLICT` | 409 | false | 5 | The same idempotency key was reused with a different request body. Mint a fresh key per logical operation. |

## plugin

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `PLUGIN_UNAVAILABLE` | 503 | true | 3 | A plugin call failed or timed out. Check `enclave plugin logs`; policy plugins fail closed by default. |

## project

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `PROJECT_BUSY` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |

## request

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `INVALID_ARGUMENT` | 400 | false | 2 | A field failed validation; `details` names it. Fix the value and retry unchanged otherwise. |
| `UNSUPPORTED_CAPABILITY` | 501 | false | 1 | The daemon or host lacks the capability the call needs. Check `GET /v1/daemon` capabilities and degrade or upgrade. |
| `UNSUPPORTED_SCHEMA_VERSION` | 400 | false | 1 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `PAYLOAD_TOO_LARGE` | 413 | false | 2 | The request body exceeds the daemon limit. Chunk the payload or use the streaming file APIs. |
| `STREAM_INTERRUPTED` | 503 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |

## sandbox

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `SANDBOX_NOT_FOUND` | 404 | false | 4 | The sandbox name is wrong or lives in another project. List sandboxes in the current project to confirm. |
| `SANDBOX_ALREADY_EXISTS` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `SANDBOX_ALREADY_RUNNING` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `SANDBOX_NOT_RUNNING` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `SANDBOX_BUSY` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `SANDBOX_AT_CAPACITY` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |

## template

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `TEMPLATE_NOT_FOUND` | 404 | false | 4 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `SNAPSHOT_NOT_FOUND` | 404 | false | 4 | No snapshot with that name exists on the workspace. List snapshots to confirm; retention may have pruned it. |
| `SNAPSHOT_IN_USE` | 409 | false | 5 | A template seeds from this snapshot. Remove the template reference first, or keep the snapshot pinned. |
| `CLONE_SOURCE_BUSY` | 409 | true | 3 | The source workspace changed or locked mid-clone. Retry once it is idle; clones never take a destructive lock. |

## workspace

| Code | HTTP | Retryable | CLI exit | Cause and fix |
|---|---|---|---|---|
| `WORKSPACE_NOT_FOUND` | 404 | false | 4 | The workspace name is wrong or lives in another sandbox. `ensure` creates it if that was the intent. |
| `WORKSPACE_ALREADY_EXISTS` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_ALREADY_RUNNING` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_STOPPED` | 409 | false | 5 | The workspace exists but is stopped. Start it, or use `ensure` with `wait: running` to converge and wait in one call. |
| `WORKSPACE_STARTING` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_STOPPING` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_PAUSED` | 409 | false | 5 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_AT_CAPACITY` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_QUOTA_TOO_SMALL` | 422 | false | 1 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `WORKSPACE_CGROUP_BUSY` | 409 | true | 3 | See `enclave trace <operation_id>` for the phases and logs behind this failure. |
| `RESTART_REQUIRED` | 409 | false | 5 | The requested change cannot apply live. Retry with `allow_restart: true`, or schedule the restart explicitly. |

