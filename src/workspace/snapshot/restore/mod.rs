//! Restoring a workspace filesystem from a snapshot.
//!
//! The two storage tiers restore differently. A directory-backed workspace swaps the
//! directory out and copies the snapshot in; a quota-backed one swaps the disk image
//! out and has to unmount it before it can be replaced. Both keep the previous state
//! under a backup directory until the copy succeeds, so a restore that fails part way
//! puts the workspace back rather than leaving it half of each.
//!
//! The entry point owns the backup root and the choice between the two; each tier is
//! its own module because the ordering that matters is different in each.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use crate::registry::with_registry_mut;
use crate::sandbox::resolve_sandbox_id;
use crate::workspace::control::{resolve_workspace_id, set_workspace_stopped};
use crate::workspace::session;
use crate::workspace::snapshot::paths::{snapshot_path, validate_snapshot_name};
use crate::workspace::types::WorkspaceMetadata;

use super::SnapshotRestorePaths;

/// Resolve the workspace, fetch its snapshot locally if it is remote, and
/// verify the recorded digest before any restore mutation runs. Verification
/// happens outside the registry lock so the (content-sized) hash does not
/// extend the hold; snapshots are sealed/immutable, so the copy under the
/// lock afterwards reads the verified content.
fn preverify_snapshot(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
) -> Result<WorkspaceMetadata> {
    let workspace = crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))
    })?;
    crate::plugin::storage::ensure_snapshot_local(state_dir, &workspace, snapshot_name)?;
    let directory = crate::fsutil::ensure_path_within(
        Path::new(&workspace.workspace_path),
        &snapshot_path(&workspace, snapshot_name),
        "snapshot path",
    )?;
    super::verify_snapshot_digest_for_use(&directory)?;
    Ok(workspace)
}

pub fn restore_workspace_snapshot(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
) -> Result<WorkspaceMetadata> {
    crate::operation::check_cancelled()?;
    validate_snapshot_name(snapshot_name)?;
    preverify_snapshot(
        state_dir,
        sandbox_selector,
        workspace_selector,
        snapshot_name,
    )?;
    // Phase 1a (read): resolve the workspace and its sandbox metadata.
    let (workspace_id, workspace, sandbox_metadata) =
        crate::registry::with_registry(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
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
            Ok((workspace_id, workspace, sandbox.metadata.clone()))
        })?;
    // Phase 1b (unlocked): fetch and host teardown are seconds of work that
    // must not stall every lifecycle operation behind the registry lock.
    crate::plugin::storage::ensure_snapshot_local(state_dir, &workspace, snapshot_name)?;
    let mut stopped_network = None;
    if workspace.status.may_have_runtime() {
        if let Some(pid) = workspace.runtime_pid {
            session::stop_session(pid, workspace.runtime_starttime_ticks)?;
        }
        stopped_network = crate::workspace::cleanup::run_workspace_stop_cleanup(
            crate::workspace::cleanup::WorkspaceStopCleanup {
                sandbox: sandbox_metadata,
                workspace: workspace.clone(),
            },
            false,
            false,
        )?;
    }
    // Phase 1c (locked): commit the stop (when there was a runtime) with an
    // identity recheck, then mark transitional so a competing start is
    // refused while the copy runs.
    let workspace = with_registry_mut(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let record = sandbox
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        if record.runtime_pid != workspace.runtime_pid
            || record.runtime_starttime_ticks != workspace.runtime_starttime_ticks
            || record.status != workspace.status
        {
            bail!("workspace '{workspace_id}' changed while its restore was preparing");
        }
        if workspace.status.may_have_runtime() {
            crate::workspace::control::commit_workspace_stopped(
                sandbox,
                &workspace_id,
                stopped_network.as_ref(),
            )?;
        }
        let record = sandbox
            .workspaces
            .get_mut(&workspace_id)
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        record.status = crate::workspace::types::WorkspaceStatus::Stopping;
        Ok(record.clone())
    })?;
    // Phase 2 (unlocked): the filesystem copy is content-sized and must not
    // hold the registry lock; the transitional status above is the guard
    // against a competing start meanwhile.
    // Either way the transitional mark comes off under the lock; the stop
    // cleanup for a workspace that had a runtime already ran in phase 1.
    let finish = |state_dir: &Path,
                  sandbox_selector: &str,
                  workspace_id: &str|
     -> Result<WorkspaceMetadata> {
        with_registry_mut(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
            let sandbox = registry
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
            let record = sandbox
                .workspaces
                .get_mut(workspace_id)
                .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
            record.status = crate::workspace::types::WorkspaceStatus::Stopped;
            Ok(record.clone())
        })
    };
    if let Err(error) = restore_snapshot_filesystem(&workspace, snapshot_name) {
        let _ = finish(state_dir, sandbox_selector, &workspace_id);
        return Err(error);
    }
    finish(state_dir, sandbox_selector, &workspace_id)
}

pub fn restore_workspace_snapshot_from(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
    source_sandbox_selector: &str,
    source_workspace_selector: &str,
) -> Result<WorkspaceMetadata> {
    crate::operation::check_cancelled()?;
    validate_snapshot_name(snapshot_name)?;
    preverify_snapshot(
        state_dir,
        source_sandbox_selector,
        source_workspace_selector,
        snapshot_name,
    )?;
    // Phase 1a (read): resolve both sides and the project gate.
    let (workspace_id, workspace, source, sandbox_metadata) =
        crate::registry::with_registry(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
            let (workspace_id, workspace, target_project, sandbox_metadata) = {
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
                let target_project = crate::project::sandbox_project(&sandbox.metadata);
                (
                    workspace_id,
                    workspace,
                    target_project,
                    sandbox.metadata.clone(),
                )
            };
            let source = {
                let source_sandbox_id = resolve_sandbox_id(registry, source_sandbox_selector)?;
                let source_sandbox = registry
                    .sandboxes
                    .get(&source_sandbox_id)
                    .ok_or_else(|| anyhow!("sandbox '{}' not found", source_sandbox_id))?;
                if crate::project::sandbox_project(&source_sandbox.metadata) != target_project {
                    bail!("cannot seed across projects");
                }
                let source_workspace_id =
                    resolve_workspace_id(source_sandbox, source_workspace_selector)?;
                source_sandbox
                    .workspaces
                    .get(&source_workspace_id)
                    .cloned()
                    .ok_or_else(|| anyhow!("workspace '{}' not found", source_workspace_id))?
            };
            Ok((workspace_id, workspace, source, sandbox_metadata))
        })?;
    // Phase 1b (unlocked): fetch and host teardown outside the registry lock.
    crate::plugin::storage::ensure_snapshot_local(state_dir, &source, snapshot_name)?;
    let mut stopped_network = None;
    if workspace.status.may_have_runtime() {
        if let Some(pid) = workspace.runtime_pid {
            session::stop_session(pid, workspace.runtime_starttime_ticks)?;
        }
        stopped_network = crate::workspace::cleanup::run_workspace_stop_cleanup(
            crate::workspace::cleanup::WorkspaceStopCleanup {
                sandbox: sandbox_metadata,
                workspace: workspace.clone(),
            },
            false,
            false,
        )?;
    }
    // Phase 1c (locked): identity recheck, commit the stop, mark transitional.
    let workspace = with_registry_mut(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let record = sandbox
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        if record.runtime_pid != workspace.runtime_pid
            || record.runtime_starttime_ticks != workspace.runtime_starttime_ticks
            || record.status != workspace.status
        {
            bail!("workspace '{workspace_id}' changed while its restore was preparing");
        }
        if workspace.status.may_have_runtime() {
            crate::workspace::control::commit_workspace_stopped(
                sandbox,
                &workspace_id,
                stopped_network.as_ref(),
            )?;
        }
        let record = sandbox
            .workspaces
            .get_mut(&workspace_id)
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        record.status = crate::workspace::types::WorkspaceStatus::Stopping;
        Ok(record.clone())
    })?;
    // Phase 2 (unlocked): source checks and the filesystem copy.
    let copy = || -> Result<()> {
        let source_dir = crate::fsutil::ensure_path_within(
            Path::new(&source.workspace_path),
            &snapshot_path(&source, snapshot_name),
            "snapshot path",
        )?;
        if !source_dir.exists() {
            bail!("snapshot '{}' not found", snapshot_name);
        }
        if let Some(cap) = workspace.limits.disk_bytes {
            let content = super::sizes::tree_bytes(&source_dir)?;
            if content > cap {
                bail!(
                    "snapshot '{}' holds {} bytes but the target allows {}",
                    snapshot_name,
                    content,
                    cap
                );
            }
        }
        restore_snapshot_filesystem_from(&workspace, &source_dir, snapshot_name)
    };
    let finish = |state_dir: &Path,
                  sandbox_selector: &str,
                  workspace_id: &str|
     -> Result<WorkspaceMetadata> {
        with_registry_mut(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
            let sandbox = registry
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
            let record = sandbox
                .workspaces
                .get_mut(workspace_id)
                .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
            record.status = crate::workspace::types::WorkspaceStatus::Stopped;
            Ok(record.clone())
        })
    };
    if let Err(error) = copy() {
        let _ = finish(state_dir, sandbox_selector, &workspace_id);
        return Err(error);
    }
    finish(state_dir, sandbox_selector, &workspace_id)
}

mod directory;
mod disk_image;

use directory::restore_directory_snapshot;
use disk_image::restore_disk_image_snapshot;

pub(crate) fn restore_snapshot_filesystem(
    workspace: &WorkspaceMetadata,
    snapshot_name: &str,
) -> Result<()> {
    let workspace_path = PathBuf::from(&workspace.workspace_path);
    let workspace_path =
        crate::fsutil::ensure_path_within(&workspace_path, &workspace_path, "workspace path")?;
    let snapshot_dir = crate::fsutil::ensure_path_within(
        &workspace_path,
        &snapshot_path(workspace, snapshot_name),
        "snapshot path",
    )?;
    if !snapshot_dir.exists() {
        bail!("snapshot '{}' not found", snapshot_name);
    }
    restore_snapshot_filesystem_from(workspace, &snapshot_dir, snapshot_name)
}

pub(crate) fn restore_snapshot_filesystem_from(
    workspace: &WorkspaceMetadata,
    snapshot_dir: &Path,
    snapshot_name: &str,
) -> Result<()> {
    let workspace_path = PathBuf::from(&workspace.workspace_path);
    let workspace_path =
        crate::fsutil::ensure_path_within(&workspace_path, &workspace_path, "workspace path")?;
    let snapshot_fs = snapshot_dir.join("fs");
    let snapshot_home_upper = snapshot_dir.join("home-upper");
    if !snapshot_fs.exists() || !snapshot_home_upper.exists() {
        bail!("snapshot '{}' is incomplete", snapshot_name);
    }

    let backup_root = workspace_path.join(".restore-backup");
    if backup_root.exists() {
        fs::remove_dir_all(&backup_root)
            .with_context(|| format!("failed to clean {}", backup_root.display()))?;
    }
    fs::create_dir_all(&backup_root)
        .with_context(|| format!("failed to create {}", backup_root.display()))?;

    let fs_path = crate::fsutil::ensure_path_within(
        &workspace_path,
        Path::new(&workspace.filesystem_path),
        "workspace filesystem path",
    )?;
    let upper_path = crate::fsutil::ensure_path_within(
        &workspace_path,
        Path::new(&workspace.overlay_home_upper_path),
        "workspace home upper path",
    )?;
    let work_path = crate::fsutil::ensure_path_within(
        &workspace_path,
        Path::new(&workspace.overlay_home_work_path),
        "workspace home work path",
    )?;
    let merged_path = crate::fsutil::ensure_path_within(
        &workspace_path,
        Path::new(&workspace.overlay_home_merged_path),
        "workspace home merged path",
    )?;

    let result = if crate::workspace::storage::workspace_uses_disk_image(workspace) {
        restore_disk_image_snapshot(
            workspace,
            SnapshotRestorePaths {
                snapshot_fs: &snapshot_fs,
                snapshot_home_upper: &snapshot_home_upper,
                backup_root: &backup_root,
                fs_path: &fs_path,
                upper_path: &upper_path,
                work_path: &work_path,
                merged_path: &merged_path,
            },
        )
    } else {
        restore_directory_snapshot(SnapshotRestorePaths {
            snapshot_fs: &snapshot_fs,
            snapshot_home_upper: &snapshot_home_upper,
            backup_root: &backup_root,
            fs_path: &fs_path,
            upper_path: &upper_path,
            work_path: &work_path,
            merged_path: &merged_path,
        })
    };

    if backup_root.exists() {
        fs::remove_dir_all(&backup_root)
            .with_context(|| format!("failed to clean {}", backup_root.display()))?;
    }

    result
}
