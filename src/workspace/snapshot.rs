use std::collections::BTreeMap;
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

pub(crate) const SNAPSHOT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapshotMetadata {
    name: String,
    created_at: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    format_version: u32,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    keep: bool,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotOptions {
    pub labels: BTreeMap<String, String>,
    pub keep: bool,
    pub ttl_secs: Option<u64>,
    pub quiesce: bool,
}

impl SnapshotOptions {
    pub fn validate(&self) -> Result<()> {
        if self.labels.len() > 32 {
            bail!("snapshot labels accept at most 32 entries");
        }
        for (key, value) in &self.labels {
            if key.is_empty()
                || key.len() > 63
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                bail!("snapshot label keys must be 1-63 safe characters");
            }
            if value.len() > 255 || value.chars().any(char::is_control) {
                bail!(
                    "snapshot label '{key}' value must be at most 255 characters without control characters"
                );
            }
        }
        if let Some(ttl) = self.ttl_secs {
            if !(1..=31_536_000).contains(&ttl) {
                bail!("snapshot ttl_secs must be between 1 and 31536000");
            }
        }
        Ok(())
    }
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
mod consistency;
mod create;
mod delete;
mod hash;
mod list;
mod paths;
mod restore;
mod sizes;

pub use archive::{export_workspace_snapshot_archive, import_workspace_snapshot_archive};
pub(crate) use create::create_workspace_snapshot_unmirrored;
pub use create::{create_workspace_snapshot, create_workspace_snapshot_with_options};
pub use delete::delete_workspace_snapshot;
pub(crate) use hash::digest_tree;
pub use hash::{SnapshotDiffEntry, SnapshotVerification};
pub use list::{count_project_snapshots, gc_workspace_snapshots, list_workspace_snapshots};
pub use restore::{restore_workspace_snapshot, restore_workspace_snapshot_from};

pub(crate) fn verify_snapshot_directory(directory: &Path) -> Result<bool> {
    let metadata = read_snapshot_metadata(directory)?;
    let actual = hash::digest_tree(&[
        ("fs", &directory.join("fs")),
        ("home-upper", &directory.join("home-upper")),
    ])?;
    // Fail closed: a digest-less snapshot cannot be verified, so it must
    // not pass where verify_workspace_snapshot reports ok=false.
    Ok(metadata.digest.as_deref() == Some(actual.as_str()))
}

/// Verify a snapshot directory against its recorded digest, failing closed
/// on mismatch or a missing digest. Restore paths call this before copying
/// snapshot content into a live workspace, so bit-rot or tampering is
/// reported instead of silently seeded.
pub(crate) fn verify_snapshot_digest_for_use(directory: &Path) -> Result<()> {
    let metadata = read_snapshot_metadata(directory).with_context(|| {
        format!(
            "failed to read snapshot metadata at {}",
            directory.display()
        )
    })?;
    let actual = hash::digest_tree(&[
        ("fs", &directory.join("fs")),
        ("home-upper", &directory.join("home-upper")),
    ])?;
    match metadata.digest.as_deref() {
        Some(expected) if expected == actual => Ok(()),
        Some(expected) => bail!(
            "snapshot at {} failed digest verification (recorded {expected}, actual {actual}); refusing to restore corrupt content",
            directory.display()
        ),
        None => bail!(
            "snapshot at {} has no recorded digest; refusing to restore unverified content",
            directory.display()
        ),
    }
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
    copy_dir_recursive, default_snapshot_name, ensure_snapshot_layout, make_tree_read_only,
    read_snapshot_metadata, seal_snapshot_payloads, snapshot_directory, snapshot_path,
    snapshots_root, temporary_workspace, validate_snapshot_name,
};

#[cfg(test)]
#[path = "../../tests/src/workspace/snapshot.rs"]
mod tests;

// The garbage-collection order is exercised directly by the snapshot tests.
#[cfg(test)]
pub(crate) use list::newest_first;
