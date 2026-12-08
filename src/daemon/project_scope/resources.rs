//! Project resource quotas over declared workspace limits.

use super::*;

#[derive(Default)]
struct ResourceTotals {
    disk: i128,
    memory: i128,
    cpu: f64,
    processes: i128,
}

pub(super) fn ensure_resource_quota(
    state_dir: &std::path::Path,
    project: &str,
    quotas: &project::ProjectQuotas,
    usage: &project::ProjectUsage,
    action: &str,
    params: &serde_json::Value,
) -> Result<()> {
    if quotas.max_memory_bytes.is_none()
        && quotas.max_disk_bytes.is_none()
        && quotas.max_cpu_percent.is_none()
        && quotas.max_processes.is_none()
    {
        return Ok(());
    }
    let mut totals = ResourceTotals {
        disk: usage.allocated_disk_bytes as i128,
        memory: usage.running_memory_bytes as i128,
        cpu: usage.running_cpu_percent,
        processes: usage.running_process_limit as i128,
    };
    match action {
        "workspace.create" | "template.instantiate" => {
            let limits = crate::daemon::dispatch::params::parse_workspace_limits_create(params)?
                .with_daemon_defaults();
            let running = params
                .get("start")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            add_workspace(&mut totals, quotas, project, &limits, running)?;
        }
        "workspace.clone" => {
            let current = current_workspace(state_dir, params).ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::InvalidRequest,
                    "workspace.clone must name its source workspace",
                )
            })?;
            // Charge the effective limits: the handler applies the request's
            // limits overrides on top of the source, so checking the source
            // limits alone would undercharge a clone raised above them.
            let mut limits = current.limits.clone();
            match params.get("limits") {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Object(_)) => {
                    limits.apply_update(
                        &crate::daemon::dispatch::params::parse_workspace_limits_update(
                            &params["limits"],
                        )?,
                    )?;
                }
                Some(_) => {
                    return Err(crate::error::coded(
                        crate::error::ErrorCode::InvalidRequest,
                        "clone limits must be an object",
                    ));
                }
            }
            for _ in 0..super::clone_count(params) {
                add_workspace(&mut totals, quotas, project, &limits, false)?;
            }
        }
        "workspace.start" => {
            let Some(current) = current_workspace(state_dir, params) else {
                return Ok(());
            };
            if current.status.is_running() {
                return Ok(());
            }
            add_workspace(&mut totals, quotas, project, &current.limits, true)?;
        }
        "workspace.start_many" => {
            for spec in params
                .get("workspaces")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
            {
                add_batch_workspace(state_dir, &mut totals, quotas, project, spec)?;
            }
        }
        "workspace.update" => {
            let Some(current) = current_workspace(state_dir, params) else {
                return Ok(());
            };
            let mut proposed = current.limits.clone();
            proposed.apply_update(
                &crate::daemon::dispatch::params::parse_workspace_limits_update(params)?,
            )?;
            replace_workspace(&mut totals, quotas, project, &current, &proposed)?;
        }
        "workspace.resize" => {
            let Some(current) = current_workspace(state_dir, params) else {
                return Ok(());
            };
            if let Some(new_disk) =
                crate::daemon::dispatch::params::parse_optional_disk_bytes(params)?
            {
                totals.disk =
                    totals.disk - current.limits.disk_bytes.unwrap_or(0) as i128 + new_disk as i128;
            }
            if let Some(new_memory) =
                crate::daemon::dispatch::params::parse_optional_memory_bytes(params)?
            {
                let mut proposed = current.limits.clone();
                proposed.memory_bytes = new_memory;
                replace_workspace(&mut totals, quotas, project, &current, &proposed)?;
            }
        }
        _ => {}
    }
    check_total(quotas.max_disk_bytes, totals.disk, project, "disk")?;
    check_total(quotas.max_memory_bytes, totals.memory, project, "memory")?;
    if let Some(limit) = quotas.max_cpu_percent {
        if totals.cpu > limit {
            return Err(capacity(project, "CPU", limit, totals.cpu));
        }
    }
    check_total(quotas.max_processes, totals.processes, project, "process")?;
    Ok(())
}

fn add_workspace(
    totals: &mut ResourceTotals,
    quotas: &project::ProjectQuotas,
    project: &str,
    limits: &crate::workspace::WorkspaceLimits,
    running: bool,
) -> Result<()> {
    if quotas.max_disk_bytes.is_some() {
        let value = limits.disk_bytes.ok_or_else(|| {
            crate::error::coded(
                crate::error::ErrorCode::Conflict,
                format!(
                    "project '{project}' enforces a disk capacity; create the workspace with disk_mb"
                ),
            )
        })?;
        totals.disk += value as i128;
    }
    if running {
        add_running(totals, quotas, project, limits)?;
    }
    Ok(())
}

fn add_running(
    totals: &mut ResourceTotals,
    quotas: &project::ProjectQuotas,
    project: &str,
    limits: &crate::workspace::WorkspaceLimits,
) -> Result<()> {
    if quotas.max_memory_bytes.is_some() {
        totals.memory += required(limits.memory_bytes, project, "memory", "memory_mb")? as i128;
    }
    if quotas.max_cpu_percent.is_some() {
        totals.cpu += required(limits.cpu_percent, project, "CPU", "cpu_percent")?;
    }
    if quotas.max_processes.is_some() {
        totals.processes +=
            required(limits.max_processes, project, "process", "max_procs")? as i128;
    }
    Ok(())
}

fn replace_workspace(
    totals: &mut ResourceTotals,
    quotas: &project::ProjectQuotas,
    project: &str,
    current: &crate::workspace::WorkspaceMetadata,
    proposed: &crate::workspace::WorkspaceLimits,
) -> Result<()> {
    let running = current.status.is_running();
    // Disk is charged for every workspace (running or not), matching how
    // add_workspace and the usage totals count it; without this an update
    // raising disk_mb bypassed max_disk_bytes entirely.
    if quotas.max_disk_bytes.is_some() {
        let old = current.limits.disk_bytes.unwrap_or(0) as i128;
        let new = required(proposed.disk_bytes, project, "disk", "disk_mb")? as i128;
        totals.disk = totals.disk - old + new;
    }
    // Running totals only count running workspaces: a stopped workspace's
    // update must not enter them (previously `new` was added unconditionally
    // while `old` was subtracted only when running, inflating usage and
    // causing false conflicts in both directions).
    if running {
        if quotas.max_memory_bytes.is_some() {
            let old = current.limits.memory_bytes.unwrap_or(0) as i128;
            let new = required(proposed.memory_bytes, project, "memory", "memory_mb")? as i128;
            totals.memory = totals.memory - old + new;
        }
        if quotas.max_cpu_percent.is_some() {
            let old = current.limits.cpu_percent.unwrap_or(0.0);
            totals.cpu =
                totals.cpu - old + required(proposed.cpu_percent, project, "CPU", "cpu_percent")?;
        }
        if quotas.max_processes.is_some() {
            let old = current.limits.max_processes.unwrap_or(0) as i128;
            let new = required(proposed.max_processes, project, "process", "max_procs")? as i128;
            totals.processes = totals.processes - old + new;
        }
    }
    Ok(())
}

fn add_batch_workspace(
    state_dir: &std::path::Path,
    totals: &mut ResourceTotals,
    quotas: &project::ProjectQuotas,
    project: &str,
    spec: &serde_json::Value,
) -> Result<()> {
    let current = current_workspace(state_dir, spec);
    let mut proposed = current
        .as_ref()
        .map(|workspace| workspace.limits.clone())
        .unwrap_or_else(|| crate::workspace::WorkspaceLimits::default().with_daemon_defaults());
    let explicit = crate::daemon::dispatch::params::parse_workspace_limits_create(spec)?;
    overlay_limits(&mut proposed, &explicit);
    if quotas.max_disk_bytes.is_some() {
        let value = proposed.disk_bytes.ok_or_else(|| {
            crate::error::coded(
                crate::error::ErrorCode::Conflict,
                format!(
                    "project '{project}' enforces a disk capacity; create the workspace with disk_mb"
                ),
            )
        })?;
        let old = current
            .as_ref()
            .and_then(|workspace| workspace.limits.disk_bytes)
            .unwrap_or(0);
        totals.disk += value as i128 - old as i128;
    }
    if current
        .as_ref()
        .is_some_and(|workspace| workspace.status.is_running())
    {
        if let Some(old) = current.as_ref() {
            subtract_running(totals, quotas, &old.limits);
        }
    }
    add_running(totals, quotas, project, &proposed)?;
    Ok(())
}

fn subtract_running(
    totals: &mut ResourceTotals,
    quotas: &project::ProjectQuotas,
    limits: &crate::workspace::WorkspaceLimits,
) {
    if quotas.max_memory_bytes.is_some() {
        totals.memory -= limits.memory_bytes.unwrap_or(0) as i128;
    }
    if quotas.max_cpu_percent.is_some() {
        totals.cpu -= limits.cpu_percent.unwrap_or(0.0);
    }
    if quotas.max_processes.is_some() {
        totals.processes -= limits.max_processes.unwrap_or(0) as i128;
    }
}

fn overlay_limits(
    target: &mut crate::workspace::WorkspaceLimits,
    explicit: &crate::workspace::WorkspaceLimits,
) {
    if explicit.cpu_seconds.is_some() {
        target.cpu_seconds = explicit.cpu_seconds;
    }
    if explicit.cpu_percent.is_some() {
        target.cpu_percent = explicit.cpu_percent;
    }
    if explicit.memory_bytes.is_some() {
        target.memory_bytes = explicit.memory_bytes;
    }
    if explicit.max_processes.is_some() {
        target.max_processes = explicit.max_processes;
    }
    if explicit.max_open_files.is_some() {
        target.max_open_files = explicit.max_open_files;
    }
    if explicit.disk_bytes.is_some() {
        target.disk_bytes = explicit.disk_bytes;
    }
}

fn required<T>(value: Option<T>, project: &str, resource: &str, field: &str) -> Result<T> {
    value.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "project '{project}' enforces a {resource} capacity; set {field} for every workspace in the project"
            ),
        )
    })
}

fn check_total(max: Option<u64>, total: i128, project: &str, resource: &str) -> Result<()> {
    if let Some(limit) = max {
        if total > limit as i128 {
            return Err(capacity(project, resource, limit, total as f64));
        }
    }
    Ok(())
}

fn capacity(
    project: &str,
    resource: &str,
    limit: impl std::fmt::Display,
    next: impl std::fmt::Display,
) -> anyhow::Error {
    crate::error::coded(
        crate::error::ErrorCode::Conflict,
        format!(
            "project '{project}' {resource} capacity is {limit} and the request would use {next}"
        ),
    )
}

fn current_workspace(
    state_dir: &std::path::Path,
    params: &serde_json::Value,
) -> Option<crate::workspace::WorkspaceMetadata> {
    let sandbox = params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(serde_json::Value::as_str)?;
    let workspace = params
        .get("workspace")
        .or_else(|| params.get("workspace_id"))
        .or_else(|| params.get("source"))
        .or_else(|| params.get("name"))
        .and_then(serde_json::Value::as_str)?;
    crate::workspace::workspace_metadata(state_dir, sandbox, workspace).ok()
}
