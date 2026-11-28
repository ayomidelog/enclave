use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::workspace;
use crate::workspace::jobs;
use crate::workspace::ps::ProcessEntry;

use super::error::Target;
use super::handlers::Env;

pub(super) fn list(sandbox: &str, workspace_name: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let metadata = workspace::workspace_metadata(&env.config.state_dir, sandbox, workspace_name)
        .map_err(|error| workspace_error(sandbox, workspace_name, error))?;
    let entries = env.call(
        Target::Workspace,
        Some(sandbox),
        Some(workspace_name),
        "process.list",
        json!({}),
    )?;
    let entries: Vec<ProcessEntry> = serde_json::from_value(entries).map_err(internal)?;
    let mut processes = Vec::new();
    for entry in entries {
        if entry.sandbox != metadata.sandbox_id && entry.sandbox != sandbox {
            continue;
        }
        if entry.workspace != metadata.name && entry.workspace != workspace_name {
            continue;
        }
        for process in entry.processes {
            processes.push(json!({
                "pid": workspace::processes::namespace_pid(process.pid).unwrap_or(process.pid),
                "host_pid": process.pid,
                "ppid": workspace::processes::namespace_pid(process.ppid).unwrap_or(process.ppid),
                "pgid": workspace::processes::namespace_pid(process.process_group)
                    .unwrap_or(process.process_group),
                "command": process.command,
                "age_secs": process.age_secs,
                "cpu_percent": process.cpu_percent,
                "rss_bytes": process.rss_bytes,
                "threads": process.threads,
                "detached": process.detached,
                "job_id": process.job_id,
            }));
        }
    }
    Ok(Value::Array(processes))
}

pub(super) fn signal(
    sandbox: &str,
    workspace_name: &str,
    pid: u32,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let name = body
        .get("signal")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'signal'"))?;
    let signal = signal_number(name).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidSignal,
            format!("signal {name} is not allowed"),
        )
        .with_details(
            json!({ "allowed": ["TERM", "INT", "HUP", "KILL", "STOP", "CONT", "USR1", "USR2"] }),
        )
    })?;
    let host_pid = workspace::processes::signal_workspace_process(
        &env.config.state_dir,
        sandbox,
        workspace_name,
        pid,
        signal,
    )
    .map_err(|error| {
        let code = if format!("{error:#}").contains("not found") {
            ErrorCode::ProcessNotFound
        } else {
            ErrorCode::Internal
        };
        ApiError::new(code, format!("{error:#}"))
            .with_details(json!({ "sandbox": sandbox, "workspace": workspace_name, "pid": pid }))
    })?;
    Ok(json!({
        "pid": pid,
        "host_pid": host_pid,
        "signal": name,
        "signaled": true,
    }))
}

pub(super) fn kill(
    sandbox: &str,
    workspace_name: &str,
    pid: u32,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    signal(
        sandbox,
        workspace_name,
        pid,
        &json!({ "signal": "KILL" }),
        env,
    )
}

pub(super) fn jobs(sandbox: &str, workspace_name: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    env.call(
        Target::Workspace,
        Some(sandbox),
        Some(workspace_name),
        "workspace.jobs.list",
        json!({
            "sandbox": sandbox,
            "workspace": workspace_name,
        }),
    )
}

pub(super) fn cancel_job(
    sandbox: &str,
    workspace_name: &str,
    job_id: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let metadata = workspace::workspace_metadata(&env.config.state_dir, sandbox, workspace_name)
        .map_err(|error| workspace_error(sandbox, workspace_name, error))?;
    let job = jobs::load(&env.config.state_dir, job_id).map_err(|error| {
        ApiError::new(ErrorCode::OperationNotFound, format!("{error:#}"))
            .with_details(json!({ "job_id": job_id }))
    })?;
    if job.sandbox_id != metadata.sandbox_id || job.workspace_id != metadata.id {
        return Err(ApiError::new(
            ErrorCode::ProcessNotFound,
            format!("job {job_id} does not belong to this workspace"),
        )
        .with_details(json!({ "job_id": job_id })));
    }
    let (job, cancelled) = jobs::cancel(
        &env.config.state_dir,
        job_id,
        "cancelled through the control API",
    )
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    Ok(json!({
        "job_id": job.id,
        "status": job.status.as_str(),
        "cancelled": cancelled,
        "pid": job.pid,
    }))
}

fn signal_number(name: &str) -> Option<i32> {
    Some(match name.to_ascii_uppercase().as_str() {
        "TERM" => libc::SIGTERM,
        "INT" => libc::SIGINT,
        "HUP" => libc::SIGHUP,
        "KILL" => libc::SIGKILL,
        "STOP" => libc::SIGSTOP,
        "CONT" => libc::SIGCONT,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        _ => return None,
    })
}

fn workspace_error(sandbox: &str, workspace_name: &str, error: anyhow::Error) -> ApiError {
    ApiError::new(
        ErrorCode::WorkspaceNotFound,
        format!("workspace {workspace_name} in sandbox {sandbox} was not found: {error:#}"),
    )
    .with_details(json!({ "sandbox": sandbox, "workspace": workspace_name }))
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}
