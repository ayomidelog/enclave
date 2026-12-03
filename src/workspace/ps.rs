use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::registry::with_registry;

use super::session;
use super::types::WorkspaceStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub sandbox: String,
    pub workspace: String,
    pub status: String,
    pub uptime: Option<u64>,
    pub pid: Option<u32>,
    #[serde(default)]
    pub processes: Vec<super::WorkspaceProcess>,
}

pub fn list_process_status(state_dir: &std::path::Path) -> Result<Vec<ProcessEntry>> {
    let probes = with_registry(state_dir, |registry| {
        let mut probes = Vec::new();
        for sandbox in registry.sandboxes.values() {
            if crate::project::sandbox_project(&sandbox.metadata) != crate::project::current() {
                continue;
            }
            for workspace in sandbox.workspaces.values() {
                probes.push(ProcessProbe {
                    sandbox: sandbox.metadata.name.clone(),
                    workspace: workspace.name.clone(),
                    status: workspace.status.clone(),
                    pid: workspace.runtime_pid,
                    starttime_ticks: workspace.runtime_starttime_ticks,
                });
            }
        }
        Ok(probes)
    })?;

    let workers = crate::parallel::worker_count("ENCLAVE_PS_WORKERS", probes.len(), 4);
    let mut entries = crate::parallel::map_bounded(probes, workers, |probe| {
        let (status, pid, uptime) = resolve_live_status(&probe);
        ProcessEntry {
            sandbox: probe.sandbox,
            workspace: probe.workspace,
            status,
            uptime,
            pid,
            processes: pid
                .and_then(|pid| {
                    let jobs = with_registry(state_dir, |registry| {
                        Ok(registry
                            .sandboxes
                            .values()
                            .flat_map(|sandbox| sandbox.workspaces.values())
                            .find(|workspace| workspace.runtime_pid == Some(pid))
                            .map(|workspace| (workspace.sandbox_id.clone(), workspace.id.clone())))
                    })
                    .ok()
                    .flatten();
                    let job_pids =
                        jobs.clone()
                            .map_or_else(Default::default, |(sandbox_id, workspace_id)| {
                                super::activity_service::job_processes_from_disk(
                                    state_dir,
                                    &sandbox_id,
                                    &workspace_id,
                                )
                                .unwrap_or_default()
                            });
                    let exec_operations =
                        jobs.map_or_else(Default::default, |(sandbox_id, workspace_id)| {
                            super::activity_service::exec_operations_from_disk(
                                state_dir,
                                &sandbox_id,
                                &workspace_id,
                            )
                            .unwrap_or_default()
                        });
                    super::list_workspace_processes(pid, &job_pids, &exec_operations).ok()
                })
                .unwrap_or_default(),
        }
    })
    .into_iter()
    .enumerate()
    .map(|(index, entry)| entry.ok_or_else(|| anyhow::anyhow!("ps worker {index} dropped its job")))
    .collect::<Result<Vec<_>>>()?;

    entries.sort_by(|a, b| {
        a.sandbox
            .cmp(&b.sandbox)
            .then_with(|| a.workspace.cmp(&b.workspace))
    });
    Ok(entries)
}

fn resolve_live_status(probe: &ProcessProbe) -> (String, Option<u32>, Option<u64>) {
    if !probe.status.is_running() {
        return (probe.status.as_str().to_string(), None, None);
    }

    let Some(pid) = probe.pid else {
        return ("stopped".to_string(), None, None);
    };

    if !session::process_matches(pid, probe.starttime_ticks) {
        return ("stale".to_string(), None, None);
    }

    let uptime = compute_uptime(pid);
    ("running".to_string(), Some(pid), uptime)
}

#[derive(Debug, Clone)]
struct ProcessProbe {
    sandbox: String,
    workspace: String,
    status: WorkspaceStatus,
    pid: Option<u32>,
    starttime_ticks: Option<u64>,
}

fn compute_uptime(pid: u32) -> Option<u64> {
    let starttime_ticks = session::process_starttime_ticks(pid).ok()?;
    let clock_ticks_per_sec = clock_ticks_per_second()?;
    let uptime_secs = system_uptime_secs()?;

    let start_secs = starttime_ticks / clock_ticks_per_sec;
    Some(uptime_secs.saturating_sub(start_secs))
}

fn system_uptime_secs() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    let first = raw.split_whitespace().next()?;
    first.parse::<f64>().ok().map(|v| v as u64)
}

fn clock_ticks_per_second() -> Option<u64> {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return None;
    }
    Some(ticks as u64)
}

pub fn format_uptime(total_secs: u64) -> String {
    let days = total_secs / 86400;
    let hours = (total_secs % 86400) / 3600;
    let minutes = (total_secs % 3600) / 60;

    if days > 0 {
        format!("{}d {}h {}m", days, hours, minutes)
    } else if hours > 0 {
        format!("{}h {}m", hours, minutes)
    } else {
        format!("{}m", minutes)
    }
}

#[cfg(test)]
#[path = "../../tests/src/workspace/ps.rs"]
mod tests;
