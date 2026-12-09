use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};

use crate::registry::with_registry;
use crate::sandbox::resolve_sandbox_id;
use crate::workspace::control::resolve_workspace_id;

use super::paths::{snapshot_directory, validate_snapshot_name};

pub fn delete_workspace_snapshot(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
) -> Result<()> {
    crate::operation::check_cancelled()?;
    validate_snapshot_name(snapshot_name)?;
    let workspace = with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))
    })?;
    let snapshot = snapshot_directory(&workspace, snapshot_name)?;
    if !snapshot.is_dir() {
        bail!("snapshot '{}' not found", snapshot_name);
    }
    crate::plugin::storage::delete_snapshot(state_dir, &workspace, snapshot_name)?;
    fs::remove_dir_all(&snapshot)
        .with_context(|| format!("failed to remove snapshot {}", snapshot.display()))?;
    Ok(())
}
