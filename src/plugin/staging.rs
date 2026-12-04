//! Staging directories for plugin-produced trees.
//!
//! Storage and bootstrap plugins build their output under their own data
//! directory, where the sandbox allows writes, and the daemon validates the
//! tree before installing it at its real location. Nothing the plugin writes
//! is trusted until the staging path is re-resolved and shown to still sit
//! under that directory.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::manifest::PluginView;

/// A fresh staging directory for one plugin call: `<data-dir>/<area>/<uuid>`.
///
/// `area` groups calls by kind (`storage/put`, `bootstrap`); the leaf itself
/// is left for the plugin to create.
pub(crate) fn staging_path(state_dir: &Path, plugin: &PluginView, area: &str) -> Result<PathBuf> {
    let data = super::process::ensure_data_dir(state_dir, &plugin.name)?;
    let data =
        fs::canonicalize(&data).with_context(|| format!("failed to resolve {}", data.display()))?;
    let root = data.join(area);
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    let root =
        fs::canonicalize(&root).with_context(|| format!("failed to resolve {}", root.display()))?;
    if !root.starts_with(&data) {
        bail!("{area} staging root escapes plugin data directory");
    }
    Ok(root.join(uuid::Uuid::new_v4().to_string()))
}

/// Re-resolve a staging path after the plugin ran and return its canonical
/// form. Anything outside the plugin data directory, or not a directory, is
/// rejected.
pub(crate) fn validate_staging(
    state_dir: &Path,
    plugin: &PluginView,
    staging: &Path,
    what: &str,
) -> Result<PathBuf> {
    let data = super::process::ensure_data_dir(state_dir, &plugin.name)?;
    let data =
        fs::canonicalize(&data).with_context(|| format!("failed to resolve {}", data.display()))?;
    let staging = fs::canonicalize(staging)
        .with_context(|| format!("failed to resolve {}", staging.display()))?;
    if !staging.starts_with(&data) || !staging.is_dir() {
        bail!("{what} escapes plugin data directory");
    }
    Ok(staging)
}
