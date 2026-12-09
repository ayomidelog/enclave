//! Trust-key discovery and revocation.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::signature::{key_fingerprint, read_public_key};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustKey {
    pub name: String,
    pub path: PathBuf,
    pub fingerprint: String,
    pub system: bool,
}

pub fn list(state_dir: &Path) -> Result<Vec<TrustKey>> {
    let roots = [
        (state_dir.join("plugin-keys"), false),
        (PathBuf::from("/etc/enclave/plugin-keys.d"), true),
    ];
    let mut keys = Vec::new();
    for (root, system) in roots {
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to read plugin key directory {}", root.display())
                })
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("failed to read {}", root.display()))?;
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("pub") {
                continue;
            }
            let name = path
                .file_stem()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| anyhow::anyhow!("plugin key {} has no usable name", path.display()))?
                .to_string();
            let key = read_public_key(&path)?;
            keys.push(TrustKey {
                name,
                path,
                fingerprint: key_fingerprint(&key),
                system,
            });
        }
    }
    keys.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.system.cmp(&right.system))
    });
    Ok(keys)
}

pub fn remove(state_dir: &Path, name: &str) -> Result<bool> {
    validate_name(name)?;
    let root = state_dir.join("plugin-keys");
    let path = root.join(format!("{name}.pub"));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("plugin key {} is not a regular file", path.display());
    }
    fs::remove_file(&path).with_context(|| format!("failed to remove {}", path.display()))?;
    Ok(true)
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        bail!("plugin key name must be between 1 and 128 characters");
    }
    if !name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
    {
        bail!("plugin key name may only contain letters, digits, '-', '_', and '.'");
    }
    if name == "." || name == ".." {
        bail!("plugin key name is not usable");
    }
    Ok(())
}
