use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::manifest::validate_name;

fn state_root(state_dir: &Path) -> PathBuf {
    state_dir.join("plugin-state")
}

fn state_path(state_dir: &Path, name: &str) -> PathBuf {
    state_root(state_dir).join(name)
}

pub(super) fn effective_enabled(state_dir: &Path, name: &str, manifest: bool) -> Result<bool> {
    validate_name(name)?;
    let path = state_path(state_dir, name);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(manifest),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()))
        }
    };
    match raw.trim() {
        "enabled" => Ok(true),
        "disabled" => Ok(false),
        other => bail!(
            "{} contains an unknown plugin state {:?}",
            path.display(),
            other
        ),
    }
}

pub(super) fn set_enabled(state_dir: &Path, name: &str, enabled: bool) -> Result<()> {
    validate_name(name)?;
    let root = state_root(state_dir);
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", root.display()))?;
    let state = if enabled { "enabled\n" } else { "disabled\n" };
    crate::fsutil::write_file_atomic(&state_path(state_dir, name), state.as_bytes(), 0o600)
        .with_context(|| format!("failed to update plugin {name} state"))
}
