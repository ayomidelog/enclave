//! Named list profiles: reusable collections of list references.
//!
//! A profile names an ordered set of list references (with actions,
//! exceptions, and categories); policies include profiles by name and
//! the daemon expands them store-side before compiling. Explicit
//! lists come first, then profiles in named order, so expansion is
//! deterministic and reviewable. Profiles are flat (no nesting) and
//! operator-defined; there are no built-ins.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use enclave_netpolicy::policy::RawListReference;
use serde::{Deserialize, Serialize};

/// One stored profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileDoc {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub lists: Vec<RawListReference>,
}

pub fn profiles_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("profiles")
}

fn profile_path(state_dir: &Path, name: &str) -> PathBuf {
    profiles_dir(state_dir).join(format!("{name}.json"))
}

/// Read one profile, if it exists.
pub fn read_profile(state_dir: &Path, name: &str) -> Result<Option<ProfileDoc>> {
    if !super::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    match std::fs::read(profile_path(state_dir, name)) {
        Ok(raw) => {
            let doc: ProfileDoc = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse profile '{name}'"))?;
            Ok(Some(doc))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read profile '{name}'")),
    }
}

/// Every profile name, sorted.
pub fn list_profiles(state_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(profiles_dir(state_dir)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if super::lists::valid_name(stem) {
            names.push(stem.to_string());
        }
    }
    names.sort();
    names
}

/// Validate a profile document: name matches, references are
/// well-formed `name@version` shapes (resolution stays apply-time,
/// like inline references).
fn check_doc(name: &str, doc: &ProfileDoc) -> Result<()> {
    if !super::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    if doc.name != name {
        anyhow::bail!("profile name mismatch: path '{name}' holds '{}'", doc.name);
    }
    for list in &doc.lists {
        if super::lists::split_reference(&list.reference).is_none() {
            anyhow::bail!("malformed list reference '{}'", list.reference);
        }
    }
    Ok(())
}

/// Create or replace a profile.
pub fn write_profile(state_dir: &Path, name: &str, doc: &ProfileDoc) -> Result<()> {
    check_doc(name, doc)?;
    let dir = profiles_dir(state_dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    crate::fsutil::write_file_atomic(
        &profile_path(state_dir, name),
        &serde_json::to_vec_pretty(doc)?,
        0o600,
    )
    .with_context(|| format!("failed to write profile '{name}'"))?;
    Ok(())
}

/// Delete a profile. Policies including it refuse with the consumers
/// named (deleting under a policy would fail its next apply closed).
pub fn delete_profile(state_dir: &Path, name: &str) -> Result<()> {
    if !super::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    if read_profile(state_dir, name)?.is_none() {
        anyhow::bail!("unknown profile '{name}'");
    }
    let refs = profile_references(state_dir, name);
    if !refs.is_empty() {
        anyhow::bail!("profile '{name}' is included by {}", refs.join(", "));
    }
    std::fs::remove_file(profile_path(state_dir, name))
        .with_context(|| format!("failed to delete profile '{name}'"))?;
    Ok(())
}

/// Workspaces whose stored policy includes `name` (`sandbox/workspace`
/// labels).
pub fn profile_references(state_dir: &Path, name: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for (sandbox, entry) in registry.sandboxes.iter() {
            for (workspace, meta) in entry.workspaces.iter() {
                let Ok(Some(doc)) =
                    super::policy_doc::read_doc(std::path::Path::new(&meta.workspace_path))
                else {
                    continue;
                };
                let included = doc
                    .bundle
                    .layers
                    .values()
                    .any(|layer| layer.profiles.iter().any(|profile| profile == name));
                if included {
                    found.push(format!("{sandbox}/{workspace}"));
                }
            }
        }
        Ok(found)
    });
    if let Ok(found) = found {
        refs = found;
    }
    refs.sort();
    refs.dedup();
    refs
}

/// Expand every profile a bundle names into its layer's list set:
/// explicit lists first, then profiles in named order. Unknown
/// profiles fail closed (the apply/store/validate never goes through
/// half-expanded). Clears the profile names, so everything downstream
/// (compile, nft, `netd`) sees plain lists.
pub fn expand_profiles(
    state_dir: &Path,
    bundle: &mut enclave_netpolicy::compiler::RawPolicyBundle,
) -> Result<()> {
    for layer in bundle.layers.values_mut() {
        if layer.profiles.is_empty() {
            continue;
        }
        let mut expanded = std::mem::take(&mut layer.lists);
        for profile in std::mem::take(&mut layer.profiles) {
            let doc = read_profile(state_dir, &profile)?
                .ok_or_else(|| anyhow::anyhow!("unknown profile '{profile}'"))?;
            expanded.extend(doc.lists.iter().cloned());
        }
        layer.lists = expanded;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/network/profiles.rs"]
mod tests;
