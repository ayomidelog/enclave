//! Aggregate resource statistics for the daemon's running workspaces.

use chrono::{SecondsFormat, Utc};
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::workspace::{self, WorkspaceStatus};

use super::handlers::Env;

pub(super) fn list(env: &Env<'_>) -> Result<Value, ApiError> {
    let stats = workspace::list_running_workspace_stats(&env.config.state_dir)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    Ok(aggregate(stats))
}

pub(super) fn sandbox(env: &Env<'_>, sandbox: &str) -> Result<Value, ApiError> {
    let status = crate::sandbox::sandbox_status(&env.config.state_dir, sandbox)
        .map_err(|error| ApiError::new(ErrorCode::SandboxNotFound, format!("{error:#}")))?;
    let stats = workspace::list_running_workspace_stats(&env.config.state_dir)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?
        .into_iter()
        .filter(|item| item.sandbox_id == status.id)
        .collect();
    Ok(aggregate(stats))
}

fn aggregate(stats: Vec<crate::workspace::WorkspaceStatsReport>) -> Value {
    let count = |status: WorkspaceStatus| stats.iter().filter(|item| item.status == status).count();
    let sum = |value: fn(&crate::workspace::WorkspaceStatsReport) -> Option<u64>| {
        stats.iter().filter_map(value).sum::<u64>()
    };
    let memory_usage = sum(|item| item.memory_usage_bytes);
    let memory_limit = sum(|item| item.memory_limit_bytes);
    let cpu_percent = stats
        .iter()
        .filter_map(|item| item.cpu_percent)
        .sum::<f64>();
    json!({
        "at": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "count": stats.len(),
        "running": count(WorkspaceStatus::Running),
        "paused": count(WorkspaceStatus::Paused),
        "processes": stats.iter().map(|item| item.process_count).sum::<usize>(),
        "tasks": sum(|item| item.task_count),
        "cpu": { "percent": cpu_percent },
        "memory": { "usage_bytes": memory_usage, "limit_bytes": memory_limit },
        "network": {
            "rx_bytes": sum(|item| item.net_rx_bytes),
            "tx_bytes": sum(|item| item.net_tx_bytes),
        },
        "io": {
            "read_bytes": sum(|item| item.block_read_bytes),
            "write_bytes": sum(|item| item.block_write_bytes),
        },
        "items": stats,
    })
}
