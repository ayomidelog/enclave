use std::collections::{BTreeMap, HashSet};

use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::workspace;
use crate::workspace::jobs;
use crate::workspace::ps::ProcessEntry;

use super::error::Target;
use super::handlers::Env;

pub(super) fn list(
    request: &HttpRequest,
    sandbox: &str,
    workspace_name: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let mut processes = collect_process_values(sandbox, workspace_name, env)?;
    if let Some(detached) = request.query.get("detached").map(String::as_str) {
        let wanted = match detached {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                return Err(ApiError::new(
                    ErrorCode::InvalidArgument,
                    "detached must be true or false",
                ))
            }
        };
        processes.retain(|process| process["detached"].as_bool().unwrap_or(false) == wanted);
    }
    if request
        .query
        .get("tree")
        .is_some_and(|value| value == "true")
    {
        processes = nest_processes(processes);
    }
    Ok(Value::Array(processes))
}

pub(super) fn get(
    sandbox: &str,
    workspace_name: &str,
    pid: u32,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    collect_process_values(sandbox, workspace_name, env)?
        .into_iter()
        .find(|process| process["pid"].as_u64() == Some(pid as u64))
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::ProcessNotFound,
                format!("process {pid} was not found in the workspace"),
            )
            .with_details(json!({ "sandbox": sandbox, "workspace": workspace_name, "pid": pid }))
        })
}

pub(super) fn kill_all(
    sandbox: &str,
    workspace_name: &str,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let grace_ms = body
        .get("grace_ms")
        .and_then(Value::as_u64)
        .unwrap_or(3000)
        .clamp(0, 60_000);
    let outcome = workspace::processes::kill_all_workspace_processes(
        &env.config.state_dir,
        sandbox,
        workspace_name,
        grace_ms,
    )
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    serde_json::to_value(outcome).map_err(internal)
}

fn collect_process_values(
    sandbox: &str,
    workspace_name: &str,
    env: &Env<'_>,
) -> Result<Vec<Value>, ApiError> {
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
                "state": process.state,
                "age_secs": process.age_secs,
                "age_ms": process.age_ms,
                "cpu_percent": process.cpu_percent,
                "rss_bytes": process.rss_bytes,
                "threads": process.threads,
                "detached": process.detached,
                "job_id": process.job_id,
                "exec_operation_id": process.exec_operation_id,
            }));
        }
    }
    Ok(processes)
}

fn nest_processes(processes: Vec<Value>) -> Vec<Value> {
    let pids = processes
        .iter()
        .filter_map(|process| process["pid"].as_u64())
        .collect::<HashSet<_>>();
    let mut children: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let mut roots = Vec::new();
    for process in processes {
        let pid = process["pid"].as_u64().unwrap_or(0);
        let ppid = process["ppid"].as_u64().unwrap_or(0);
        if pid != ppid && pids.contains(&ppid) {
            children.entry(ppid).or_default().push(process);
        } else {
            roots.push(process);
        }
    }
    for root in &mut roots {
        attach_children(root, &mut children);
    }
    roots
}

fn attach_children(node: &mut Value, children: &mut BTreeMap<u64, Vec<Value>>) {
    let pid = node["pid"].as_u64().unwrap_or(0);
    let nested = children.remove(&pid).map(|mut nested| {
        for child in &mut nested {
            attach_children(child, children);
        }
        nested
    });
    // Records are built as objects just above, but a non-object must
    // skip nesting, never panic the worker.
    if let Some(map) = node.as_object_mut() {
        map.insert(
            "children".to_string(),
            Value::Array(nested.unwrap_or_default()),
        );
    }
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

/// The one signal policy for workspace processes, shared by the
/// processes API and exec-stream control frames: eight names, with
/// or without a `SIG` prefix and in any case, or their numbers.
/// Anything else refuses.
pub(super) fn signal_number(raw: &str) -> Option<i32> {
    const ALLOWED: [(&str, i32); 8] = [
        ("TERM", libc::SIGTERM),
        ("INT", libc::SIGINT),
        ("HUP", libc::SIGHUP),
        ("KILL", libc::SIGKILL),
        ("STOP", libc::SIGSTOP),
        ("CONT", libc::SIGCONT),
        ("USR1", libc::SIGUSR1),
        ("USR2", libc::SIGUSR2),
    ];
    if let Ok(number) = raw.trim().parse::<i32>() {
        return ALLOWED
            .iter()
            .find(|(_, allowed)| *allowed == number)
            .map(|(_, allowed)| *allowed);
    }
    let name = raw.trim().to_ascii_uppercase();
    let name = name.strip_prefix("SIG").unwrap_or(&name);
    ALLOWED
        .iter()
        .find(|(allowed, _)| *allowed == name)
        .map(|(_, number)| *number)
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
