use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::registry::with_registry;
use crate::sandbox::resolve_sandbox_id;

use super::control::resolve_workspace_id;
use super::types::{WorkspaceMetadata, WorkspaceSnapshotArchiveInfo, WorkspaceSnapshotInfo};

pub const DEFAULT_SNAPSHOT_KEEP: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapshotMetadata {
    name: String,
    created_at: String,
    #[serde(default)]
    digest: Option<String>,
}

struct SnapshotRestorePaths<'a> {
    snapshot_fs: &'a Path,
    snapshot_home_upper: &'a Path,
    backup_root: &'a Path,
    fs_path: &'a Path,
    upper_path: &'a Path,
    work_path: &'a Path,
    merged_path: &'a Path,
}

mod archive;
mod create;
mod delete;
mod hash;
mod list;
mod paths;
mod restore;

pub use archive::{export_workspace_snapshot_archive, import_workspace_snapshot_archive};
pub use create::create_workspace_snapshot;
pub(crate) use create::create_workspace_snapshot_unmirrored;
pub use delete::delete_workspace_snapshot;
pub use hash::{SnapshotDiffEntry, SnapshotVerification};
pub use list::{count_project_snapshots, gc_workspace_snapshots, list_workspace_snapshots};
pub use restore::restore_workspace_snapshot;

pub(crate) fn verify_snapshot_directory(directory: &Path) -> Result<bool> {
    let metadata = read_snapshot_metadata(directory)?;
    let actual = hash::digest_tree(&[
        ("fs", &directory.join("fs")),
        ("home-upper", &directory.join("home-upper")),
    ])?;
    Ok(metadata
        .digest
        .as_deref()
        .is_none_or(|expected| expected == actual))
}

pub fn verify_workspace_snapshot(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
) -> Result<hash::SnapshotVerification> {
    let (snapshot, metadata) = snapshot_context(
        state_dir,
        sandbox_selector,
        workspace_selector,
        snapshot_name,
    )?;
    let actual = hash::digest_tree(&[
        ("fs", &snapshot.join("fs")),
        ("home-upper", &snapshot.join("home-upper")),
    ])?;
    Ok(hash::SnapshotVerification {
        name: snapshot_name.to_string(),
        ok: metadata.digest.as_deref() == Some(actual.as_str()),
        expected: metadata.digest,
        actual,
    })
}

pub fn diff_workspace_snapshots(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    left: &str,
    right: &str,
) -> Result<Vec<hash::SnapshotDiffEntry>> {
    let (left_snapshot, _) =
        snapshot_context(state_dir, sandbox_selector, workspace_selector, left)?;
    let (right_snapshot, _) =
        snapshot_context(state_dir, sandbox_selector, workspace_selector, right)?;
    hash::diff_trees(
        &[
            ("fs", &left_snapshot.join("fs")),
            ("home-upper", &left_snapshot.join("home-upper")),
        ],
        &[
            ("fs", &right_snapshot.join("fs")),
            ("home-upper", &right_snapshot.join("home-upper")),
        ],
    )
}

fn snapshot_context(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
) -> Result<(PathBuf, SnapshotMetadata)> {
    validate_snapshot_name(snapshot_name)?;
    with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))?;
        crate::plugin::storage::ensure_snapshot_local(state_dir, &workspace, snapshot_name)?;
        let snapshot = snapshot_directory(&workspace, snapshot_name)?;
        if !snapshot.is_dir() {
            bail!("snapshot '{}' not found", snapshot_name);
        }
        let metadata = read_snapshot_metadata(&snapshot)?;
        Ok((snapshot, metadata))
    })
}

// Shared between the snapshot modules above.
pub(crate) use paths::{
    copy_dir_recursive, default_snapshot_name, ensure_snapshot_layout, read_snapshot_metadata,
    snapshot_directory, snapshot_path, snapshots_root, temporary_workspace, validate_snapshot_name,
};

#[cfg(test)]
#[path = "../../tests/src/workspace/snapshot.rs"]
mod tests;

// The garbage-collection order is exercised directly by the snapshot tests.
#[cfg(test)]
pub(crate) use list::newest_first;
