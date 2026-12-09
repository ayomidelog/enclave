//! Comparing what Enclave believes it created against what is on the host.
//!
//! Two descriptions of the same thing exist at all times: the desired state, which is
//! the registry and the per-directory metadata, and the observed state, which is the
//! host: the processes, mounts, cgroups, network interfaces, firewall rules, loop
//! devices, and published listeners that are actually there. Every check here answers
//! one question about one resource and reports a disagreement; none of them infers what
//! an operator meant, because a check that guessed would turn a difference it does not
//! understand into a change to the host.
//!
//! A check never signals a process or removes anything. Repair is the separate half: it
//! follows a stated precedence rule rather than picking a side, and what it cannot
//! reconcile it reports instead of overwriting.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::registry::{ensure_registry, repair_registry, with_registry};

mod activity;
mod capabilities;
mod preflight;

pub(crate) use capabilities::{
    cgroup_v2_available, disk_backend_available, idmapped_mounts_available, iptables_available,
    overlay_available,
};
pub(crate) use preflight::failed;
pub use preflight::{preflight, PreflightCheck};
mod cgroups;
mod firewall;
mod incomplete;
mod journal;
mod mounts;
mod network;
mod orphans;
mod ports;
mod registry;
mod runtime;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DoctorReport {
    pub status: String,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DoctorRepairReport {
    pub registry: crate::registry::RepairReport,
    /// Mounts under the state directory that Enclave created and removed.
    ///
    /// This is the total a repair released, and it counts two things that are found
    /// in two passes: the storage mounts of workspaces the registry describes as
    /// stopped, and anything else left mounted under the sandboxes tree. The two are
    /// reported as one number because they describe the same host state — what was
    /// mounted under the state directory before the run and is not after it — and two
    /// counters would make a reader add them and get a number that counts a mount
    /// twice.
    pub unmounted_stale_mounts: usize,
    /// Mounts under the state directory that Enclave did not create and refused
    /// to unmount, described as `<mountpoint> (source <source>)`.
    #[serde(default)]
    pub foreign_stale_mounts: Vec<String>,
    /// Workspace records whose storage was unmounted because the registry described
    /// them as stopped.
    ///
    /// A workspace in this count is one whose record said `stopped` while its image was
    /// still mounted. It is not a separate repair from [`Self::unmounted_stale_mounts`]:
    /// it says which of those mounts were a stopped workspace's, which is the case that
    /// names a workspace rather than a path.
    pub reconciled_workspace_mounts: usize,
    /// Workspace records whose persisted lifecycle state disagreed with what was
    /// actually running and which were brought back in line, such as a start that
    /// was interrupted before it could commit.
    #[serde(default)]
    pub reconciled_runtime_records: usize,
    #[serde(default)]
    pub removed_stale_workspace_cgroups: usize,
    #[serde(default)]
    pub removed_stale_firewall_rules: usize,
    /// Running workspaces repair stopped because their idle policy had expired.
    #[serde(default)]
    pub stopped_idle_workspaces: usize,
    /// Persisted incomplete-cleanup entries dropped because their workspace
    /// record is gone, meaning a later teardown finished the job.
    #[serde(default)]
    pub pruned_cleanup_entries: usize,
    pub daemon_state_consistent: bool,
}

impl DoctorCheck {
    pub(super) fn ok(name: &str, detail: &str) -> Self {
        Self {
            name: name.to_string(),
            status: "ok".to_string(),
            detail: detail.to_string(),
        }
    }

    pub(super) fn warn(name: &str, detail: &str) -> Self {
        Self {
            name: name.to_string(),
            status: "warn".to_string(),
            detail: detail.to_string(),
        }
    }
}
/// The state only the running daemon can answer for.
///
/// Two of the checks cannot be answered from the filesystem. Published ports are
/// held by threads inside the daemon, and an operation whose journal record is
/// still open may simply be running right now. Both live in the daemon's memory,
/// so a caller that has no daemon gets the filesystem checks rather than a report
/// that looks complete and is not.
pub struct DaemonState<'a> {
    pub port_publisher: &'a crate::network::publish::PortPublisher,
    pub active_operations: &'a crate::daemon::active_operations::ActiveOperations,
    pub activity: &'a crate::workspace::ActivityService,
    pub policy: &'a crate::daemon::policy::IdlePolicy,
    pub leases: &'a crate::daemon::leases::LifecycleLeases,
}

/// Run every check, including the ones that need the daemon's own state.
pub fn run_doctor(state_dir: &Path, daemon: Option<&DaemonState<'_>>) -> Result<DoctorReport> {
    let running = daemon
        .map(|daemon| {
            daemon
                .active_operations
                .in_flight()
                .into_iter()
                .map(|operation| operation.id)
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    let mut checks = vec![
        registry::check_registry_consistency(state_dir),
        mounts::check_orphaned_mounts(state_dir),
        mounts::check_sandbox_rootfs_mounts(state_dir),
        cgroups::check_stale_workspace_cgroups(state_dir),
        network::check_workspace_network(state_dir),
        network::check_host_subnet(),
        network::check_workspace_loop_devices(state_dir),
        firewall::check_stale_firewall_rules(),
        runtime::check_stale_runtime_state(state_dir),
        runtime::check_workspace_tmp_integrity(state_dir),
        runtime::check_workspace_storage(state_dir),
        orphans::check_orphan_runtimes(state_dir),
        incomplete::check_cleanup_incomplete(state_dir),
        journal::check_operation_journal(state_dir, &running),
        capabilities::check_host_capabilities(),
        activity::check_workspace_activity(
            state_dir,
            daemon.and_then(|daemon| daemon.policy.idle_stop_after_secs),
            |sandbox, workspace| {
                daemon.is_some_and(|daemon| {
                    daemon.activity.keeps_workspace_running(sandbox, workspace)
                })
            },
            |sandbox, workspace| {
                daemon.is_some_and(|daemon| {
                    daemon
                        .port_publisher
                        .has_live_workspace_connections(sandbox, workspace)
                })
            },
            |sandbox, workspace| {
                daemon.map_or(0, |daemon| {
                    daemon.activity.active_commands(sandbox, workspace)
                        + usize::from(
                            daemon
                                .activity
                                .has_active_foreground_job(sandbox, workspace),
                        )
                })
            },
        ),
        activity::check_task_counts(
            state_dir,
            daemon.map_or(1024, |daemon| daemon.policy.task_count_threshold),
        ),
        activity::check_detached_processes(
            state_dir,
            daemon.map_or(32, |daemon| daemon.policy.detached_process_threshold),
            |sandbox, workspace| {
                daemon.map_or_else(Default::default, |daemon| {
                    daemon.activity.job_processes(sandbox, workspace)
                })
            },
        ),
    ];
    if let Some(daemon) = daemon {
        checks.push(ports::check_published_ports(
            state_dir,
            daemon.port_publisher,
        ));
    }

    let all_ok = checks.iter().all(|c| c.status == "ok");
    let status = if all_ok {
        "healthy".to_string()
    } else {
        "issues_detected".to_string()
    };

    Ok(DoctorReport { status, checks })
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn repair_doctor(state_dir: &Path, socket_path: &Path) -> Result<DoctorRepairReport> {
    repair_doctor_with_policy(state_dir, socket_path, None)
}

/// Repair the host and, when a live daemon is available, enforce idle policy
/// through the same verified stop path the sweeper uses.
pub fn repair_doctor_with_policy(
    state_dir: &Path,
    socket_path: &Path,
    daemon: Option<&DaemonState<'_>>,
) -> Result<DoctorRepairReport> {
    fs::create_dir_all(state_dir.join("sandboxes"))
        .with_context(|| format!("failed to initialize storage at {}", state_dir.display()))?;
    ensure_registry(state_dir)?;

    let (active_roots, stopped_workspaces) = with_registry(state_dir, |registry| {
        let mut active_roots = Vec::new();
        let mut stopped_workspaces = Vec::new();
        for sandbox in registry.sandboxes.values() {
            // A shared-base rootfs overlay is mounted for the sandbox's whole
            // lifetime, running or not, so it is never a stale mount.
            active_roots.push(PathBuf::from(&sandbox.metadata.rootfs_path));
            if sandbox.metadata.status.rootfs_is_mounted() {
                active_roots.push(PathBuf::from(&sandbox.metadata.mounted_rootfs_path));
            }
            for workspace in sandbox.workspaces.values() {
                if crate::workspace::workspace_runtime_is_active(workspace) {
                    active_roots.push(PathBuf::from(&workspace.workspace_path));
                } else {
                    stopped_workspaces.push(workspace.clone());
                }
            }
        }
        Ok((active_roots, stopped_workspaces))
    })?;

    // Per-workspace storage unmounts run in parallel and one failure skips
    // only that workspace: a single stuck mount must not abort the whole
    // repair (which is exactly the state repair exists to clear), nor
    // serialize the run behind every workspace's retries.
    let storage_workers = crate::parallel::worker_count(
        "ENCLAVE_CLEANUP_WORKERS",
        stopped_workspaces.len(),
        crate::parallel::parallelism().clamp(1, 4),
    );
    let storage_outcomes =
        crate::parallel::map_bounded(stopped_workspaces, storage_workers, |workspace| {
            match crate::workspace::ensure_workspace_storage_unmounted(&workspace) {
                Ok(()) => 1usize,
                Err(error) => {
                    tracing::warn!(
                        "doctor repair could not unmount storage for workspace '{}': {error:#}",
                        workspace.id
                    );
                    0usize
                }
            }
        });
    let reconciled_workspace_mounts: usize = storage_outcomes.into_iter().flatten().sum();
    let mut stale_mounts = 0usize;
    let mut foreign_mounts = Vec::new();
    for (_, sandboxes_dir) in crate::project::sandbox_roots(state_dir)? {
        match crate::workspace::unmount_mounts_at_or_below_excluding(&sandboxes_dir, &active_roots)
        {
            Ok(report) => {
                stale_mounts += report.unmounted;
                foreign_mounts.extend(report.foreign);
            }
            Err(error) => {
                tracing::warn!(
                    "doctor repair could not unmount stale mounts below {}: {error:#}",
                    sandboxes_dir.display()
                );
            }
        }
    }
    if !foreign_mounts.is_empty() {
        tracing::warn!(
            "{} mount(s) under project sandbox roots were not created by Enclave and were left in place: {}",
            foreign_mounts.len(),
            foreign_mounts.join("; ")
        );
    }
    // Cgroup cleanup is best-effort drift removal: a read failure here
    // must not abort the repairs that already succeeded.
    let removed_stale_workspace_cgroups =
        match cgroups::cgroup_ownership(state_dir).and_then(|ownership| {
            cgroups::remove_empty_workspace_cgroups(Path::new(cgroups::CGROUP_ROOT), &ownership)
                .map_err(anyhow::Error::from)
        }) {
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!("doctor repair skipped stale cgroup removal: {error:#}");
                0
            }
        };
    // A rule scoped to an interface that no longer exists can never match again,
    // and the ownership comment is what proves Enclave installed it. Removing it
    // here is what lets an operator retire the leaks an older release left behind.
    // Repair is also reachable without the privilege to read the firewall, and
    // failing the whole run over that would hide the repairs that did work. The
    // count reports what was actually removed.
    let removed_stale_firewall_rules = match firewall::remove_stale_firewall_rules() {
        Ok(removed) => removed,
        Err(error) => {
            tracing::warn!("stale firewall rule repair skipped: {error:#}");
            0
        }
    };
    let registry = repair_registry(state_dir, false)?;

    // Repair fixes the registry against what is on disk; this brings the
    // persisted lifecycle state back in line with what is actually running. Both
    // belong here because both answer the same question an operator is asking
    // when they run repair: make the records describe the host. Without it a
    // workspace left `starting` by an interrupted launch stays `starting`
    // forever, and the check that reports it names a problem repair cannot fix.
    let reconciled_runtime_records = match crate::sandbox::reconcile_runtime_state(state_dir) {
        Ok(count) => count,
        Err(error) => {
            tracing::warn!("doctor repair could not reconcile runtime records: {error:#}");
            0
        }
    };
    let pruned_cleanup_entries = match incomplete::prune_resolved(state_dir) {
        Ok(count) => count,
        Err(error) => {
            tracing::warn!("doctor repair could not prune resolved cleanup entries: {error:#}");
            0
        }
    };

    let stopped_idle_workspaces = if let Some(daemon) = daemon {
        let candidates = crate::workspace::activity_service::idle_candidates(
            state_dir,
            daemon.activity,
            daemon.policy.idle_stop_after_secs,
            chrono::Utc::now(),
        )?;
        let mut stopped = 0usize;
        for workspace in candidates {
            let _lease = match daemon
                .leases
                .acquire_workspace_only(&workspace.sandbox_id, &workspace.id)
            {
                Ok(lease) => lease,
                Err(error) => {
                    tracing::warn!(
                        workspace = %workspace.id,
                        "doctor repair could not acquire the workspace lease: {error:#}"
                    );
                    continue;
                }
            };
            let current = match crate::workspace::workspace_metadata(
                state_dir,
                &workspace.sandbox_id,
                &workspace.id,
            ) {
                Ok(current) => current,
                Err(_) => continue,
            };
            let Some(threshold) =
                crate::workspace::idle_threshold(&current, daemon.policy.idle_stop_after_secs)
            else {
                continue;
            };
            if current.status != crate::workspace::WorkspaceStatus::Running
                || current.keep_running
                || daemon
                    .port_publisher
                    .has_live_workspace_connections(&current.sandbox_id, &current.id)
                || daemon
                    .activity
                    .active_commands(&current.sandbox_id, &current.id)
                    > 0
                || daemon
                    .activity
                    .has_active_foreground_job(&current.sandbox_id, &current.id)
                || daemon
                    .activity
                    .keeps_workspace_running(&current.sandbox_id, &current.id)
                || !crate::workspace::is_idle(&current, threshold, chrono::Utc::now(), 0)
            {
                continue;
            }
            match crate::workspace::stop_workspace_with_certificate(
                state_dir,
                &current.sandbox_id,
                &current.id,
            ) {
                Ok((metadata, certificate)) => {
                    daemon
                        .activity
                        .prune_terminal_jobs(&metadata.sandbox_id, &metadata.id);
                    daemon
                        .port_publisher
                        .clear_workspace_ports(&metadata.sandbox_id, &metadata.id);
                    if certificate.is_complete() {
                        stopped += 1;
                    } else {
                        tracing::warn!(
                            "doctor repair stopped idle workspace '{}' but cleanup was incomplete: {}",
                            metadata.id,
                            certificate.failure_summary()
                        );
                    }
                }
                Err(error) => tracing::warn!(
                    "doctor repair could not stop idle workspace '{}': {error:#}",
                    current.id
                ),
            }
        }
        stopped
    } else {
        0
    };

    let daemon_state_consistent = crate::daemon::state_lock::read_state_lock_record(state_dir)?
        .is_some_and(|record| {
            record.pid == std::process::id()
                && record.socket == socket_path.to_string_lossy()
                && record.binary_version == env!("CARGO_PKG_VERSION")
        });
    if !daemon_state_consistent {
        anyhow::bail!(
            "daemon state lock does not match pid={} socket={} version={}",
            std::process::id(),
            socket_path.display(),
            env!("CARGO_PKG_VERSION")
        );
    }

    Ok(DoctorRepairReport {
        registry,
        unmounted_stale_mounts: stale_mounts,
        foreign_stale_mounts: foreign_mounts,
        reconciled_workspace_mounts,
        reconciled_runtime_records,
        removed_stale_workspace_cgroups,
        removed_stale_firewall_rules,
        stopped_idle_workspaces,
        pruned_cleanup_entries,
        daemon_state_consistent,
    })
}
#[cfg(test)]
#[path = "../../tests/src/doctor/mod.rs"]
mod tests;

// The checks live in their own modules; the doctor tests reach them through the
// module root so the test file stays one flat list of check behaviours.
#[cfg(test)]
pub(crate) use cgroups::check_stale_workspace_cgroups as check_stale_cgroups;
#[cfg(test)]
pub(crate) use firewall::check_stale_firewall_rules;
#[cfg(test)]
pub(crate) use firewall::stale_anti_spoof_rules;
#[cfg(test)]
pub(crate) use incomplete::check_cleanup_incomplete;
#[cfg(test)]
pub(crate) use journal::check_operation_journal;
#[cfg(test)]
pub(crate) use mounts::check_sandbox_rootfs_mounts as check_sandbox_rootfs;
#[cfg(test)]
pub(crate) use mounts::{check_orphaned_mounts, classify_sandbox_mounts};
