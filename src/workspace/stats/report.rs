//! Assembling one workspace's stats report from what the readers returned.
//!
//! Every field is a preference order rather than a single source. The cgroup is
//! authoritative when the workspace has one, because it covers the whole process
//! tree and holds the limit the kernel is enforcing; the runtime process and the
//! configured workspace limits are the fallbacks. That order matters: a workspace
//! whose cgroup is gone should still report something useful rather than nothing,
//! and a field whose sources are all absent stays `None` instead of being
//! reported as zero.

use anyhow::Result;

use super::super::activity::idle_threshold;
use super::super::activity_service::ActivityService;
use super::super::session;
use super::super::types::{
    CpuStats, DiskStats, IoStats, LifecycleStats, MemoryStats, NetworkStats, PidsStats,
    WorkspaceMetadata, WorkspaceStatsReport, WorkspaceStatus,
};
use super::readers::{
    count_cgroup_processes, count_connections, parse_limit_value, read_cgroup_io_stats,
    read_cpu_stat, read_memory_details, read_network_stats, read_proc_io_stats, read_proc_status,
};

pub(super) fn build_workspace_stats(
    workspace: WorkspaceMetadata,
    pid: Option<u32>,
    activity: &ActivityService,
    daemon_idle_default: Option<u64>,
) -> Result<WorkspaceStatsReport> {
    // Every read below is best effort: a process that exited between the
    // registry read and this call is a normal race, and the report still has to
    // be produced for the workspaces that are still running.
    let cgroup_path = pid
        .map(crate::sandbox::cgroup::runtime_cgroup_path)
        .transpose()?
        .flatten();
    let cgroup_stats = cgroup_path
        .as_ref()
        .and_then(|path| crate::sandbox::cgroup::read_cgroup_stats(path).ok());

    let process_count = cgroup_path
        .as_ref()
        .and_then(|path| count_cgroup_processes(path))
        .or_else(|| {
            pid.and_then(|runtime_pid| session::count_processes_in_pid_namespace(runtime_pid).ok())
        })
        .unwrap_or(0);
    let proc_status = pid.and_then(|runtime_pid| read_proc_status(runtime_pid).ok());
    let cpu_stat = cgroup_path
        .as_ref()
        .map(|path| read_cpu_stat(path))
        .unwrap_or_default();
    let memory_details = cgroup_path
        .as_ref()
        .map(|path| read_memory_details(path))
        .unwrap_or_default();

    let percent = cpu_stat.usage_usec.and_then(|usage| {
        activity.cpu_percent_for_usage(&workspace.sandbox_id, &workspace.id, usage)
    });

    let io_stats = cgroup_path
        .as_ref()
        .and_then(|path| read_cgroup_io_stats(path).ok())
        .or_else(|| pid.and_then(|runtime_pid| read_proc_io_stats(runtime_pid).ok()));
    let net_stats = pid.and_then(|runtime_pid| read_network_stats(runtime_pid).ok());
    let connections = pid.and_then(count_connections);

    let memory_usage_bytes = cgroup_stats
        .as_ref()
        .and_then(|stats| stats.memory_current_bytes)
        .or_else(|| {
            proc_status
                .as_ref()
                .and_then(|status| status.vm_rss_kb.map(|v| v * 1024))
        });
    let memory_limit_bytes = cgroup_stats
        .as_ref()
        .and_then(|stats| parse_limit_value(stats.memory_max_bytes.as_deref()))
        .or(workspace.limits.memory_bytes);
    let task_count = cgroup_stats.as_ref().and_then(|stats| stats.pids_current);
    let pids_limit = cgroup_stats
        .as_ref()
        .and_then(|stats| parse_limit_value(stats.pids_max.as_deref()))
        .or(workspace.limits.max_processes);

    let disk_used =
        crate::fsutil::filesystem_usage(std::path::Path::new(&workspace.filesystem_path)).ok();

    let now = chrono::Utc::now();
    let last_activity = [
        workspace.last_request_at.as_deref(),
        workspace.last_process_activity_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|at| at.parse::<chrono::DateTime<chrono::Utc>>().ok())
    .max();
    let idle_for_ms =
        last_activity.map(|at| now.signed_duration_since(at).num_milliseconds().max(0) as u64);
    let idle_threshold = idle_threshold(&workspace, daemon_idle_default);
    let idle_stop_in_ms = match (idle_threshold, idle_for_ms) {
        (Some(threshold), Some(idle)) if !workspace.keep_running && threshold > 0 => {
            Some(threshold.saturating_mul(1000).saturating_sub(idle))
        }
        _ => None,
    };

    let paused = workspace.status == WorkspaceStatus::Paused;
    // The status reported here is what the numbers were read from, not what
    // the registry says: a workspace whose runtime is gone reports stopped
    // even if the registry has not caught up.
    let status = if paused && pid.is_some() {
        WorkspaceStatus::Paused
    } else if pid.is_some() {
        WorkspaceStatus::Running
    } else {
        WorkspaceStatus::Stopped
    };
    let state = status.as_str().to_string();

    Ok(WorkspaceStatsReport {
        id: workspace.id.clone(),
        sandbox_id: workspace.sandbox_id.clone(),
        name: workspace.name.clone(),
        status,
        pid,
        cpu: CpuStats {
            usage_usec: cpu_stat.usage_usec,
            percent,
            limit_percent: workspace.limits.cpu_percent,
            throttled_usec: cpu_stat.throttled_usec,
        },
        memory: MemoryStats {
            current_bytes: memory_usage_bytes,
            peak_bytes: memory_details.peak_bytes,
            limit_bytes: memory_limit_bytes,
            oom_kills: memory_details.oom_kills,
            swap_bytes: memory_details.swap_bytes,
        },
        disk: DiskStats {
            used_bytes: disk_used.as_ref().map(|usage| usage.used_bytes),
            limit_bytes: workspace.limits.disk_bytes,
            inodes_used: disk_used.as_ref().map(|usage| usage.inodes_used),
            quota_backed: super::super::storage::workspace_uses_disk_image(&workspace),
        },
        pids: PidsStats {
            process_count,
            task_count,
            limit: pids_limit,
        },
        io: IoStats {
            read_bytes: io_stats.as_ref().map(|stats| stats.read_bytes),
            write_bytes: io_stats.as_ref().map(|stats| stats.write_bytes),
            read_iops: io_stats
                .as_ref()
                .and_then(|stats| stats.has_iops.then_some(stats.read_iops)),
            write_iops: io_stats
                .as_ref()
                .and_then(|stats| stats.has_iops.then_some(stats.write_iops)),
        },
        network: NetworkStats {
            rx_bytes: net_stats.as_ref().map(|stats| stats.rx_bytes),
            tx_bytes: net_stats.as_ref().map(|stats| stats.tx_bytes),
            connections,
        },
        lifecycle: LifecycleStats {
            state,
            last_activity_at: last_activity
                .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            idle_for_ms,
            idle_stop_in_ms,
            keep_running: workspace.keep_running,
        },
    })
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/stats_report.rs"]
mod tests;
