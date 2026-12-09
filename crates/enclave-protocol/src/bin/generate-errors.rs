use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use enclave_protocol::ErrorCode;

/// One-line cause and fix for the codes operators hit most. Codes without an
/// entry fall back to the generic trace guidance below.
const FIXES: &[(&str, &str)] = &[
    (
        "DAEMON_ABSENT",
        "No daemon is listening on the resolved socket. Start one (`enclave daemon start`) or fix the socket path.",
    ),
    (
        "DAEMON_STARTING",
        "The daemon is still booting. Wait for readiness (`GET /v1/daemon/wait-ready`) instead of sleeping a fixed delay.",
    ),
    (
        "DAEMON_BUSY",
        "The daemon is saturated. Back off per `retry_after_ms`, or drain the queue before retrying.",
    ),
    (
        "DAEMON_DRAINING",
        "The daemon is draining and refuses new work. Retry against another daemon or wait for the drain to finish.",
    ),
    (
        "QUEUE_FULL",
        "The worker queue is full. Shed load client-side and retry with backoff; sustained saturation means the pool is undersized.",
    ),
    (
        "RATE_LIMITED",
        "A rate limit fired. Honor `retry_after_ms`; if the limit is a project quota, raise it or slow the caller.",
    ),
    (
        "PERMISSION_DENIED",
        "The caller lacks the capability in `details.required_capability`. Grant it in the project policy or run as an authorized UID.",
    ),
    (
        "UNAUTHENTICATED",
        "No usable identity reached the daemon. Check the socket group, the client certificate, or the bearer token.",
    ),
    (
        "PROJECT_FORBIDDEN",
        "The identity is known but has no role on this project. Add a membership with `project shared` or use a dedicated project daemon.",
    ),
    (
        "SANDBOX_NOT_FOUND",
        "The sandbox name is wrong or lives in another project. List sandboxes in the current project to confirm.",
    ),
    (
        "WORKSPACE_STOPPED",
        "The workspace exists but is stopped. Start it, or use `ensure` with `wait: running` to converge and wait in one call.",
    ),
    (
        "WORKSPACE_NOT_FOUND",
        "The workspace name is wrong or lives in another sandbox. `ensure` creates it if that was the intent.",
    ),
    (
        "RESTART_REQUIRED",
        "The requested change cannot apply live. Retry with `allow_restart: true`, or schedule the restart explicitly.",
    ),
    (
        "EXEC_TIMEOUT",
        "The command outran `timeout_ms` and its process group was killed. Raise the timeout or stream the command instead.",
    ),
    (
        "EXEC_CANCELLED",
        "The exec was cancelled (client abort, connection loss, or explicit cancel). Partial output survives only on the streaming path.",
    ),
    (
        "EXEC_OUTPUT_LIMIT",
        "Output exceeded `max_output_bytes`. Raise the cap or switch to a streaming exec, which pages output with flow control.",
    ),
    (
        "INVALID_CWD",
        "The requested working directory does not exist or is unreachable. `details.effective` shows where the daemon would have run.",
    ),
    (
        "PATH_NOT_FOUND",
        "The file path does not exist in the workspace view. List the parent directory to confirm the spelling.",
    ),
    (
        "PATH_EXISTS",
        "The destination already exists and `overwrite` is false. Retry with overwrite enabled to replace it.",
    ),
    (
        "DISK_QUOTA_EXCEEDED",
        "The write would exceed the workspace disk allocation. Free space, grow the allocation, or write elsewhere.",
    ),
    (
        "IDEMPOTENCY_CONFLICT",
        "The same idempotency key was reused with a different request body. Mint a fresh key per logical operation.",
    ),
    (
        "OPERATION_DECLINED",
        "A confirmation was declined in non-interactive mode. Pass `--yes` (CLI) or confirm explicitly (API).",
    ),
    (
        "OPERATION_IN_PROGRESS",
        "The same idempotency key is still running. Wait on the returned operation instead of issuing new work.",
    ),
    (
        "INVALID_ARGUMENT",
        "A field failed validation; `details` names it. Fix the value and retry unchanged otherwise.",
    ),
    (
        "UNSUPPORTED_CAPABILITY",
        "The daemon or host lacks the capability the call needs. Check `GET /v1/daemon` capabilities and degrade or upgrade.",
    ),
    (
        "PAYLOAD_TOO_LARGE",
        "The request body exceeds the daemon limit. Chunk the payload or use the streaming file APIs.",
    ),
    (
        "SNAPSHOT_NOT_FOUND",
        "No snapshot with that name exists on the workspace. List snapshots to confirm; retention may have pruned it.",
    ),
    (
        "SNAPSHOT_IN_USE",
        "A template seeds from this snapshot. Remove the template reference first, or keep the snapshot pinned.",
    ),
    (
        "CLONE_SOURCE_BUSY",
        "The source workspace changed or locked mid-clone. Retry once it is idle; clones never take a destructive lock.",
    ),
    (
        "NETWORK_POLICY_INVALID",
        "A rule failed validation; the error names the rule index. Fix the rule; the old ruleset stays in force.",
    ),
    (
        "NETWORK_POLICY_UNSUPPORTED",
        "The host lacks the firewall backend the policy needs. Use a simpler preset or a host with nftables.",
    ),
    (
        "NETWORK_POLICY_APPLY_FAILED",
        "The compiled ruleset did not apply; the previous ruleset is still in force and nothing partially applied. Fix the cause in `details` and retry.",
    ),
    (
        "NETWORK_CEILING_EXCEEDED",
        "The change crosses an allow-ceiling a higher layer set. Narrow the domains or CIDRs to fit, or have the ceiling owner widen it.",
    ),
    (
        "NETWORK_LIST_NOT_FOUND",
        "No list with that name exists in this project. List names with `network list` to confirm the spelling.",
    ),
    (
        "NETWORK_LIST_FETCH_FAILED",
        "The feed fetch failed upstream; last-good stays installed. Retry once the feed recovers; sustained failures mean the URL or network needs attention.",
    ),
    (
        "NETWORK_LIST_DIGEST_MISMATCH",
        "Fetched content did not match the pinned digest; last-good stays installed. Re-pin with the feed's published digest after verifying it out of band.",
    ),
    (
        "NETWORK_LIST_CONFIRMATION_REQUIRED",
        "The change shrinks or replaces installed content. Repeat with explicit confirmation once the new version is reviewed.",
    ),
    (
        "NETWORK_CA_UNAVAILABLE",
        "The interception CA is missing or unusable. Initialize it (`network ca init`) or repair the stored keys, then retry.",
    ),
    (
        "NETWORK_MODE_FORBIDDEN",
        "Administration forbids that mode here. Use an allowed mode, or have the admin relax the mode governance.",
    ),
    (
        "NETWORK_ENFORCER_UNAVAILABLE",
        "The DNS enforcer (`enclave-netd`) is not reachable. The supervisor is restarting it; retry shortly, and check `enclave doctor` if it persists.",
    ),
    (
        "CLEANUP_INCOMPLETE",
        "Teardown left residue. `details.recovery` lists it with the exact `doctor` invocation that clears it; the daemon also retries via the reconciler.",
    ),
    (
        "PLUGIN_UNAVAILABLE",
        "A plugin call failed or timed out. Check `enclave plugin logs`; policy plugins fail closed by default.",
    ),
    (
        "INTERNAL",
        "An unexpected daemon error. Capture the `operation_id` with `enclave trace` and report it; retrying unchanged rarely helps.",
    ),
];

fn main() {
    let output = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "docs/errors.md".to_string());
    fs::write(Path::new(&output), render()).expect("write error reference");
}

fn render() -> String {
    let fixes: BTreeMap<&str, &str> = FIXES.iter().copied().collect();
    let mut groups: BTreeMap<String, Vec<ErrorCode>> = BTreeMap::new();
    for code in ErrorCode::ALL {
        groups
            .entry(format!("{:?}", code.category()).to_lowercase())
            .or_default()
            .push(*code);
    }

    let mut page = String::from(
        "# Error reference\n\n\
         Generated from the protocol error enum (`make errors`); do not edit by hand.\n\n\
         Every failure carries `code`, `message`, `retryable`, and an `operation_id`.\n\
         Only `code`, `retryable`, and the documented `details` keys are contractual;\n\
         `message` and `hint` are human wording and may change. A retryable code means\n\
         the same request may succeed if repeated unchanged after `retry_after_ms`.\n\
         For any code, `enclave trace <operation_id>` shows the phases, logs, and\n\
         audit entries behind it.\n",
    );
    for (group, codes) in &groups {
        writeln!(page, "\n## {group}\n").expect("format group");
        page.push_str("| Code | HTTP | Retryable | CLI exit | Cause and fix |\n");
        page.push_str("|---|---|---|---|---|\n");
        for code in codes {
            let fix = fixes.get(code.as_str()).copied().unwrap_or(
                "See `enclave trace <operation_id>` for the phases and logs behind this failure.",
            );
            writeln!(
                page,
                "| `{}` | {} | {} | {} | {} |",
                code.as_str(),
                code.http_status(),
                code.retryable(),
                code.cli_exit_code(),
                fix,
            )
            .expect("format row");
        }
    }
    page.push('\n');
    page
}
