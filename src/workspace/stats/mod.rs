//! Workspace resource statistics.
//!
//! Two callers exist: one workspace by name, and every running workspace for the
//! stats table. Both resolve the workspaces under the registry lock, then hand
//! the snapshots to the same collector, so the two paths cannot drift apart in
//! what they measure.
//!
//! Sampling never sleeps: every number comes from files read at call time, and
//! the CPU percentage is a delta against the previous call's baseline. The
//! collector still fans out over bounded workers because hundreds of
//! workspaces times dozens of files is enough sequential reads to feel.
//!
//! - `readers` reads the numbers from /proc and the workspace cgroups.
//! - `report` assembles one report from what the readers returned.

mod readers;
mod report;

use std::path::Path;

use anyhow::{anyhow, Result};

use crate::registry::with_registry;
use crate::sandbox;

use super::activity_service::ActivityService;
use super::control::resolve_workspace_id;
use super::session;
use super::types::{MissingStats, StatsCollection, WorkspaceMetadata, WorkspaceStatsReport};

use report::build_workspace_stats;

pub fn workspace_stats(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    activity: &ActivityService,
    daemon_idle_default: Option<u64>,
) -> Result<WorkspaceStatsReport> {
    let workspace = with_registry(state_dir, |registry| {
        let sandbox_id = sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        Ok(workspace)
    })?;
    collect_workspace_stats(state_dir, vec![workspace], activity, daemon_idle_default)?
        .reports
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("workspace stats unavailable"))
}

pub fn list_running_workspace_stats(
    state_dir: &Path,
    activity: &ActivityService,
    daemon_idle_default: Option<u64>,
) -> Result<StatsCollection> {
    let workspaces = with_registry(state_dir, |registry| {
        let mut workspaces = Vec::new();
        for sandbox in registry.sandboxes.values() {
            if crate::project::sandbox_project(&sandbox.metadata) != crate::project::current() {
                continue;
            }
            for workspace in sandbox.workspaces.values() {
                if workspace.status.is_running()
                    || workspace.status == crate::workspace::WorkspaceStatus::Paused
                {
                    workspaces.push(workspace.clone());
                }
            }
        }
        Ok(workspaces)
    })?;
    collect_workspace_stats(state_dir, workspaces, activity, daemon_idle_default)
}

/// Read every workspace's stats, in registry order.
///
/// One workspace that fails must not fail the whole call: vanishing halfway
/// through a collection is what teardown during a stats read looks like, so
/// failures are reported per workspace with their reason.
fn collect_workspace_stats(
    state_dir: &Path,
    workspaces: Vec<WorkspaceMetadata>,
    activity: &ActivityService,
    daemon_idle_default: Option<u64>,
) -> Result<StatsCollection> {
    // A workspace whose runtime is gone keeps its place in the list with no pid,
    // so the report still says it exists and is stopped.
    let jobs = workspaces
        .into_iter()
        .map(|workspace| {
            let pid = workspace
                .runtime_pid
                .filter(|pid| session::process_matches(*pid, workspace.runtime_starttime_ticks));
            (workspace, pid)
        })
        .collect::<Vec<_>>();
    let workers = crate::parallel::worker_count("ENCLAVE_STATS_WORKERS", jobs.len(), 4);
    let outcomes = crate::parallel::map_bounded(jobs, workers, |job| {
        let (workspace, pid) = job;
        let ids = (workspace.sandbox_id.clone(), workspace.id.clone());
        match build_workspace_stats(workspace, pid, activity, daemon_idle_default) {
            Ok(report) => (Some(report), None),
            Err(error) => (None, Some((ids, format!("{error:#}")))),
        }
    });
    let mut reports = Vec::new();
    let mut missing = Vec::new();
    for (index, outcome) in outcomes.into_iter().enumerate() {
        let Some((report, failure)) = outcome else {
            anyhow::bail!("stats worker {index} dropped its job");
        };
        if let Some(report) = report {
            reports.push(report);
        }
        if let Some(((sandbox_id, workspace_id), reason)) = failure {
            let reason = if workspace_still_exists(state_dir, &sandbox_id, &workspace_id) {
                format!("collection_error: {reason}")
            } else {
                "not_found".to_string()
            };
            missing.push(MissingStats {
                sandbox_id,
                workspace_id,
                reason,
            });
        }
    }
    reports.sort_by(|a, b| {
        a.sandbox_id
            .cmp(&b.sandbox_id)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(StatsCollection { reports, missing })
}

fn workspace_still_exists(state_dir: &Path, sandbox_id: &str, workspace_id: &str) -> bool {
    with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .get(sandbox_id)
            .is_some_and(|sandbox| sandbox.workspaces.contains_key(workspace_id)))
    })
    .unwrap_or(false)
}
