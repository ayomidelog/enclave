//! Aggregate resource statistics for the daemon's running workspaces.

use chrono::{SecondsFormat, Utc};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::workspace::{self, WorkspaceStatus};

use super::handlers::Env;

pub(super) fn list(request: &HttpRequest, env: &Env<'_>) -> Result<Value, ApiError> {
    let stats = workspace::list_running_workspace_stats(
        &env.config.state_dir,
        &env.services.activity,
        env.services.policy.idle_stop_after_secs,
    )
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    if request.query.get("detail").map(String::as_str) == Some("full") {
        return serde_json::to_value(stats)
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
    }
    Ok(aggregate(stats))
}

pub(super) fn sandbox(env: &Env<'_>, sandbox: &str) -> Result<Value, ApiError> {
    let status = crate::sandbox::sandbox_status(&env.config.state_dir, sandbox)
        .map_err(|error| ApiError::new(ErrorCode::SandboxNotFound, format!("{error:#}")))?;
    let collection = workspace::list_running_workspace_stats(
        &env.config.state_dir,
        &env.services.activity,
        env.services.policy.idle_stop_after_secs,
    )
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    let stats = collection
        .reports
        .into_iter()
        .filter(|item| item.sandbox_id == status.id)
        .collect();
    let missing = collection
        .missing
        .into_iter()
        .filter(|item| item.sandbox_id == status.id)
        .collect();
    Ok(aggregate(workspace::StatsCollection {
        reports: stats,
        missing,
    }))
}

pub(super) fn services(env: &Env<'_>, sandbox: &str) -> Result<Value, ApiError> {
    let entries = workspace::services::list_services(&env.config.state_dir, sandbox)
        .map_err(|error| ApiError::new(ErrorCode::SandboxNotFound, format!("{error:#}")))?;
    serde_json::to_value(entries)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

fn aggregate(collection: workspace::StatsCollection) -> Value {
    let workspace::StatsCollection { reports, missing } = collection;
    let stats = &reports;
    let count = |status: WorkspaceStatus| stats.iter().filter(|item| item.status == status).count();
    let sum = |value: fn(&crate::workspace::WorkspaceStatsReport) -> Option<u64>| {
        stats.iter().filter_map(value).sum::<u64>()
    };
    let cpu_percent = stats
        .iter()
        .filter_map(|item| item.cpu.percent)
        .sum::<f64>();
    json!({
        "at": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "count": stats.len(),
        "running": count(WorkspaceStatus::Running),
        "paused": count(WorkspaceStatus::Paused),
        "pids": {
            "process_count": stats.iter().map(|item| item.pids.process_count).sum::<usize>(),
            "task_count": sum(|item| item.pids.task_count),
        },
        "cpu": {
            "percent": cpu_percent,
            "usage_usec": sum(|item| item.cpu.usage_usec),
            "throttled_usec": sum(|item| item.cpu.throttled_usec),
        },
        "memory": {
            "current_bytes": sum(|item| item.memory.current_bytes),
            "peak_bytes": sum(|item| item.memory.peak_bytes),
            "limit_bytes": sum(|item| item.memory.limit_bytes),
            "oom_kills": sum(|item| item.memory.oom_kills),
            "swap_bytes": sum(|item| item.memory.swap_bytes),
        },
        "disk": {
            "used_bytes": sum(|item| item.disk.used_bytes),
        },
        "network": {
            "rx_bytes": sum(|item| item.network.rx_bytes),
            "tx_bytes": sum(|item| item.network.tx_bytes),
            "connections": sum(|item| item.network.connections),
        },
        "io": {
            "read_bytes": sum(|item| item.io.read_bytes),
            "write_bytes": sum(|item| item.io.write_bytes),
            "read_iops": sum(|item| item.io.read_iops),
            "write_iops": sum(|item| item.io.write_iops),
        },
        "items": reports,
        "missing": missing,
    })
}
