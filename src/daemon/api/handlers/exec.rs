use super::*;

pub(super) fn exec_result(
    result: Value,
    cwd: &str,
    started: Instant,
    max_output_bytes: Option<u64>,
) -> Result<Value, ApiError> {
    let mut stdout = result
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let mut stderr = result
        .get("stderr")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let mut truncated = false;
    if let Some(limit) = max_output_bytes {
        let limit = limit as usize;
        if stdout.len() > limit {
            stdout.truncate(limit);
            truncated = true;
        }
        if stderr.len() > limit {
            stderr.truncate(limit);
            truncated = true;
        }
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let output = enclave_protocol::ExecOutput {
        exit_code: result.get("exit_code").and_then(Value::as_i64).unwrap_or(0) as i32,
        signal: result
            .get("signal")
            .and_then(Value::as_str)
            .map(str::to_string),
        stdout_base64: engine.encode(stdout),
        stderr_base64: engine.encode(stderr),
        truncated,
        duration_ms: started.elapsed().as_millis() as u64,
        effective_cwd: crate::workspace::sanitize_workspace_cwd(cwd),
        job_id: result
            .get("job_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        mount_ns: result
            .get("mount_ns")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid_ns: result
            .get("pid_ns")
            .and_then(Value::as_str)
            .map(str::to_string),
        background_job_id: result
            .get("background_job_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        status: result
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid: result
            .get("pid")
            .and_then(Value::as_u64)
            .map(|pid| pid as u32),
    };
    serde_json::to_value(output).map_err(internal)
}

pub(crate) fn check_exec_cwd(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    cwd: &str,
) -> Result<(), ApiError> {
    let effective = crate::workspace::strict_cwd_effective(cwd);
    let reachable = effective.as_deref().is_some_and(|effective| {
        match crate::workspace::workspace_metadata(state_dir, sandbox, workspace) {
            Ok(metadata) => metadata
                .runtime_pid
                .is_none_or(|pid| crate::workspace::cwd_reachable_in_runtime(pid, effective)),
            Err(_) => true,
        }
    });
    if reachable {
        return Ok(());
    }
    let invalid = match effective {
        Some(effective) => ApiError::new(
            ErrorCode::InvalidCwd,
            format!("cwd {cwd} is not reachable in the workspace"),
        )
        .with_details(json!({
            "requested": cwd,
            "effective": effective,
        })),
        None => ApiError::new(
            ErrorCode::InvalidCwd,
            format!("cwd {cwd} is outside the workspace /home view"),
        )
        .with_details(json!({ "requested": cwd, "effective": "/home" })),
    };
    Err(invalid)
}
