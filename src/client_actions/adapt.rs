use super::*;

/// Convert envelope data back into the shape the action's callers expect.
pub(crate) fn adapt_response(
    action: &str,
    adapt: Adapt,
    params: &Value,
    data: Value,
) -> Result<Value> {
    match adapt {
        Adapt::Identity => Ok(data),
        Adapt::Ping => Ok(json!({ "status": "pong" })),
        Adapt::Unwrap(key) => data
            .get(key)
            .cloned()
            .with_context(|| format!("daemon response to '{action}' is missing '{key}'")),
        Adapt::Exec => adapt_exec_response(params, data),
        Adapt::JobFilter => adapt_job_filter(params, data),
    }
}

/// The HTTP exec shape carries base64 streams plus run metadata; commands
/// read the struct shape with plain strings. A background call keeps only
/// its job report.
fn adapt_exec_response(params: &Value, data: Value) -> Result<Value> {
    use base64::Engine;
    if params.get("background").and_then(Value::as_bool) == Some(true) {
        return Ok(json!({
            "job_id": data.get("job_id").cloned().unwrap_or(Value::Null),
            "status": data.get("status").cloned().unwrap_or(Value::Null),
            "pid": data.get("pid").cloned().unwrap_or(Value::Null),
        }));
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let decode = |name: &str| -> Result<String> {
        let encoded = data.get(name).and_then(Value::as_str).unwrap_or_default();
        let bytes = engine
            .decode(encoded)
            .with_context(|| format!("daemon exec response has invalid base64 '{name}'"))?;
        String::from_utf8(bytes)
            .with_context(|| format!("daemon exec response has non-UTF-8 '{name}'"))
    };
    Ok(json!({
        "exit_code": data.get("exit_code").cloned().unwrap_or(json!(0)),
        "signal": data.get("signal").cloned().unwrap_or(Value::Null),
        "stdout": decode("stdout_base64")?,
        "stderr": decode("stderr_base64")?,
        "mount_ns": data.get("mount_ns").cloned().unwrap_or(Value::Null),
        "pid_ns": data.get("pid_ns").cloned().unwrap_or(Value::Null),
        "job_id": data.get("job_id").cloned().unwrap_or(Value::Null),
        "background_job_id": data.get("background_job_id").cloned().unwrap_or(Value::Null),
    }))
}

/// The jobs endpoint lists every job; a caller that named one keeps one.
fn adapt_job_filter(params: &Value, data: Value) -> Result<Value> {
    let Some(job) = params
        .get("job")
        .and_then(Value::as_str)
        .filter(|job| !job.is_empty())
    else {
        return Ok(data);
    };
    let jobs = data.as_array().cloned().unwrap_or_default();
    Ok(Value::Array(
        jobs.into_iter()
            .filter(|entry| entry.get("id").and_then(Value::as_str) == Some(job))
            .collect(),
    ))
}
