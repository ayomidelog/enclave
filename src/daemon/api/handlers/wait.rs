use super::*;

pub(super) fn wait_ready(request: &HttpRequest, env: &Env<'_>) -> Result<Value, ApiError> {
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        if draining(env) {
            return Err(draining_error());
        }
        if env
            .call(Target::Daemon, None, None, "ping", json!({}))
            .is_ok()
        {
            return Ok(json!({ "ready": true }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "daemon did not become ready within {} ms",
                    timeout.as_millis()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn wait_sandbox(
    sandbox: &str,
    request: &HttpRequest,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let condition = request
        .query
        .get("condition")
        .map(String::as_str)
        .unwrap_or("running");
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        let status = match env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.status",
            json!({ "sandbox": sandbox }),
        ) {
            Ok(status) => status,
            Err(error) if condition == "absent" && error.code == ErrorCode::SandboxNotFound => {
                return Ok(json!({
                    "condition": condition,
                    "satisfied": true,
                    "sandbox": null,
                }));
            }
            Err(error) => return Err(error),
        };
        if condition_matches(&status, condition) {
            return Ok(json!({ "condition": condition, "satisfied": true, "sandbox": status }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "sandbox {sandbox} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "condition": condition,
            })));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn wait_workspace(
    sandbox: &str,
    workspace: &str,
    request: &HttpRequest,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let condition = request
        .query
        .get("condition")
        .map(String::as_str)
        .or_else(|| request.query.get("wait").map(String::as_str))
        .unwrap_or("running");
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        let status = match env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ) {
            Ok(status) => status,
            Err(error) if condition == "absent" && error.code == ErrorCode::WorkspaceNotFound => {
                return Ok(json!({
                    "condition": condition,
                    "satisfied": true,
                    "workspace": null,
                }));
            }
            Err(error) => return Err(error),
        };
        if condition_matches(&status, condition) {
            return Ok(json!({ "condition": condition, "satisfied": true, "workspace": status }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "workspace {workspace} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "condition": condition,
            })));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn condition_matches(status: &Value, condition: &str) -> bool {
    let state = status
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| status.get("state").and_then(Value::as_str))
        .unwrap_or_default();
    match condition {
        "running" => state == "running",
        "stopped" => state == "stopped",
        _ => state == condition,
    }
}
