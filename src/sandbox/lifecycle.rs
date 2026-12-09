use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};

use crate::registry::{
    ensure_registry, repair_registry, with_registry, with_registry_mut, RegistrySandbox,
};
use crate::workspace::{WorkspaceMetadata, WorkspaceStatus};

use super::bootstrap;
use super::mounts;
use super::setup_cache;
use super::types::{
    BootstrapMethod, SandboxLimits, SandboxLimitsUpdate, SandboxListItem, SandboxMetadata,
    SandboxStatus, SandboxStatusReport,
};
use super::util::{
    dir_size, ensure_sandbox_layout, generate_sandbox_id, normalize_sandbox_metadata,
    resolve_sandbox_id, sandboxes_dir, validate_debootstrap_inputs, validate_name,
};

/// Prepare the state directory for use.
///
/// This deliberately does not resolve interrupted lifecycle transitions.
/// `reconcile_runtime_state` rolls a transitional workspace back to stopped, and
/// every create calls this, so reconciling here would let one request roll back a
/// start that another request has in flight — the workspace would be marked
/// `Starting`, this would reset it to `Stopped` underneath the launch, and the
/// launch would refuse to commit its runtime. The daemon reconciles once at
/// startup and on an explicit repair, where no transition of its own is running.
pub fn init_storage(state_dir: &Path) -> Result<()> {
    fs::create_dir_all(sandboxes_dir(state_dir))
        .with_context(|| format!("failed to initialize storage at {}", state_dir.display()))?;
    bootstrap::ensure_rootfs_cache(state_dir)?;
    ensure_registry(state_dir)?;
    repair_registry(state_dir, false)?;
    restore_shared_rootfs_mounts(state_dir)?;
    Ok(())
}

/// Reconcile persisted lifecycle state with what is actually running.
///
/// Returns the number of records that had to be repaired. Called at daemon
/// start and from `registry repair`, so an interrupted transition can be
/// recovered without restarting the daemon.
pub fn reconcile_runtime_state(state_dir: &Path) -> Result<usize> {
    let sandboxes = reconcile_sandbox_states(state_dir)?;
    let workspaces = reconcile_workspace_states(state_dir)?;
    Ok(sandboxes + workspaces)
}

/// Remount shared-base rootfs overlays that are missing.
///
/// The overlay is kernel mount state, so it survives a daemon restart but not
/// a host reboot. Without this, a sandbox created before a reboot would look
/// like it had an empty rootfs.
fn restore_shared_rootfs_mounts(state_dir: &Path) -> Result<()> {
    let sandboxes = with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .filter(|entry| entry.metadata.rootfs_lower_path.is_some())
            .map(|entry| {
                let mut metadata = entry.metadata.clone();
                normalize_sandbox_metadata(&mut metadata);
                metadata
            })
            .collect::<Vec<_>>())
    })?;
    for metadata in sandboxes {
        if let Err(err) = mounts::ensure_rootfs_overlay_mounted(&metadata) {
            tracing::warn!(
                "sandbox '{}': failed to restore shared rootfs base: {err:#}",
                metadata.id
            );
        }
    }
    Ok(())
}

/// Roll back sandboxes left in a transitional state by an interrupted start or
/// stop. Both transitions end in `stopped`, and any rootfs bind mount from the
/// interrupted operation is removed first.
fn reconcile_sandbox_states(state_dir: &Path) -> Result<usize> {
    let transitional = with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .filter(|entry| entry.metadata.status.is_transitional())
            .map(|entry| {
                let mut metadata = entry.metadata.clone();
                normalize_sandbox_metadata(&mut metadata);
                metadata
            })
            .collect::<Vec<_>>())
    })?;

    let mut repaired = 0usize;
    for metadata in transitional {
        let interrupted = metadata.status.clone();
        if let Err(err) = mounts::ensure_rootfs_unmounted(&metadata) {
            tracing::warn!(
                "reconcile: failed to unmount rootfs for interrupted {:?} sandbox '{}': {err:#}",
                interrupted,
                metadata.id
            );
            continue;
        }
        // A persist failure on one sandbox (full disk, stale path) skips
        // it for this boot instead of aborting startup for all of them:
        // it stays transitional and the next boot/doctor retries it.
        if let Err(error) = with_registry_mut(state_dir, |registry| {
            let Some(entry) = registry.sandboxes.get_mut(&metadata.id) else {
                return Ok(());
            };
            entry.metadata.status = SandboxStatus::Stopped;
            persist_sandbox_metadata(&entry.metadata)
        }) {
            tracing::warn!(
                "reconcile: failed to roll back sandbox '{}' to stopped: {error:#}",
                metadata.id
            );
            continue;
        }
        tracing::warn!(
            "reconcile: rolled back interrupted {:?} transition for sandbox '{}'",
            interrupted,
            metadata.id
        );
        repaired += 1;
    }
    Ok(repaired)
}

fn reconcile_workspace_states(state_dir: &Path) -> Result<usize> {
    // Snapshot every workspace under a read lock, reconcile the clones
    // unlocked and in parallel, then commit the repaired records under
    // one short lock. The previous shape held the registry lock across
    // every workspace's host cleanup (unmounts, firewall teardown,
    // retries) serially: after a crash or reboot with many stale
    // workspaces that alone could exceed any caller's readiness timeout,
    // and one workspace's persist error aborted startup for all of them.
    // Startup is single-writer (state lock held, socket not yet serving),
    // so snapshot identity cannot change underneath us; the commit still
    // rechecks pid/starttime/status before replacing a record.
    let candidates: Vec<(SandboxMetadata, WorkspaceMetadata)> =
        with_registry(state_dir, |registry| {
            Ok(registry
                .sandboxes
                .values()
                .flat_map(|sandbox| {
                    sandbox
                        .workspaces
                        .values()
                        .map(|workspace| (sandbox.metadata.clone(), workspace.clone()))
                        .collect::<Vec<_>>()
                })
                .collect())
        })?;
    if candidates.is_empty() {
        return Ok(0);
    }
    let workers = crate::parallel::worker_count(
        "ENCLAVE_CLEANUP_WORKERS",
        candidates.len(),
        crate::parallel::parallelism().clamp(1, 4),
    );
    let outcomes = crate::parallel::map_bounded(candidates, workers, |(sandbox, mut workspace)| {
        let snapshot = (
            workspace.id.clone(),
            workspace.runtime_pid,
            workspace.runtime_starttime_ticks,
            workspace.status.clone(),
        );
        match crate::workspace::reconcile_workspace_runtime_state(&sandbox, &mut workspace) {
            Ok(true) => {
                tracing::warn!(
                    "reconcile: repaired stale runtime state for workspace '{}'",
                    workspace.id
                );
                Some((snapshot, workspace))
            }
            Ok(false) => None,
            Err(error) => {
                // One workspace's failure (full disk on its metadata
                // write, an unreadable namespace ref) skips it for this
                // boot; the record is left for the next boot or doctor.
                tracing::warn!(
                    "reconcile: workspace '{}' could not be reconciled (continuing): {error:#}",
                    workspace.id
                );
                None
            }
        }
    });
    // Snapshot identity of a repaired record: (workspace id, pid,
    // starttime, pre-repair status) rechecked at commit time.
    type ReconciledSnapshot = (String, Option<u32>, Option<u64>, WorkspaceStatus);
    let repaired: Vec<(ReconciledSnapshot, WorkspaceMetadata)> =
        outcomes.into_iter().flatten().flatten().collect();
    if repaired.is_empty() {
        return Ok(0);
    }
    let count = repaired.len();
    with_registry_mut(state_dir, |registry| {
        for ((id, pid, starttime, status), repaired) in repaired {
            let Some(sandbox) = registry.sandboxes.get_mut(&repaired.sandbox_id) else {
                continue;
            };
            let Some(record) = sandbox.workspaces.get_mut(&id) else {
                continue;
            };
            if record.runtime_pid != pid
                || record.runtime_starttime_ticks != starttime
                || record.status != status
            {
                tracing::warn!(
                    "reconcile: workspace '{id}' changed during startup reconciliation; skipping commit"
                );
                continue;
            }
            *record = repaired;
        }
        Ok(())
    })?;
    tracing::warn!("reconcile: recovered {} stale workspace(s)", count);
    Ok(count)
}

mod create;
mod destroy;
mod query;
mod setup;
mod start;
mod stop;
mod update;

pub use create::{create_sandbox, create_sandbox_with_options, SandboxCreateOptions};
pub use destroy::{destroy_sandbox, destroy_sandbox_with_mode, SandboxDestroyReport};
pub use query::{list_all_sandbox_items, list_sandbox_items, sandbox_status, sandbox_status_light};
pub use setup::exec_setup_command;
pub use start::start_sandbox;
pub use stop::{pause_sandbox, resume_sandbox, stop_sandbox};
pub use update::update_sandbox_limits;

// Shared between the sandbox lifecycle modules above.
pub(crate) use update::{persist_sandbox_metadata, persist_sandbox_metadata_with};

#[cfg(test)]
#[path = "../../tests/src/sandbox/lifecycle/mod.rs"]
mod tests;
