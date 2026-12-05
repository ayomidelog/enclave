//! Governance layers above the workspace document (N5).
//!
//! The engine already walks every layer with deny-anywhere-first, so
//! governance is storage plus merge: a system layer document lives
//! beside the workspace documents, and every apply merges it under
//! the workspace bundle before profiles expand and the policy
//! compiles. Workspace documents still reject non-workspace layers;
//! only these APIs write the system one. Project and template layers
//! stay rejected: workspaces carry no project identity yet, so there
//! is nothing correct to merge them against.

use std::path::{Path, PathBuf};

use anyhow::Context;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{AdminFlags, Layer, LayerPolicy, RawLayerDocument};
use enclave_netpolicy::rule::EnforcementLevel;
use serde::{Deserialize, Serialize};

/// The stored system layer: operator intent plus a generation that
/// bumps on every write, mirroring workspace documents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemLayerDoc {
    pub generation: u64,
    pub layer: RawLayerDocument,
}

fn layers_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("layers")
}

fn system_path(state_dir: &Path) -> PathBuf {
    layers_dir(state_dir).join("system.json")
}

fn system_lock_path(state_dir: &Path) -> PathBuf {
    layers_dir(state_dir).join("system.lock")
}

/// Read the stored system layer, or `None` when none governs.
pub fn read_system(state_dir: &Path) -> anyhow::Result<Option<SystemLayerDoc>> {
    let path = system_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            Ok(Some(serde_json::from_str(&text).with_context(|| {
                format!("failed to parse {}", path.display())
            })?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

/// Validate a system layer document the way the store consumes it:
/// it must parse as a system layer with default admin flags. Rule
/// enforcement overrides check against `Ip` here (most permissive);
/// the merged per-workspace compile re-checks them against the real
/// enforcement level at apply, so nothing slips through.
pub fn validate_system(layer: &RawLayerDocument) -> anyhow::Result<()> {
    LayerPolicy::parse(
        layer.clone(),
        Layer::System,
        EnforcementLevel::Ip,
        AdminFlags::default(),
    )
    .map_err(|error| anyhow::anyhow!("invalid system layer: {error}"))?;
    Ok(())
}

/// Store the system layer under a lock, bumping its generation.
/// Returns the stored document.
pub fn store_system(state_dir: &Path, layer: RawLayerDocument) -> anyhow::Result<SystemLayerDoc> {
    validate_system(&layer)?;
    std::fs::create_dir_all(layers_dir(state_dir))
        .with_context(|| format!("failed to create {}", layers_dir(state_dir).display()))?;
    crate::fsutil::with_file_lock(&system_lock_path(state_dir), || {
        let generation = read_system(state_dir)?
            .map(|doc| doc.generation.saturating_add(1))
            .unwrap_or(1)
            .max(1);
        let doc = SystemLayerDoc { generation, layer };
        let path = system_path(state_dir);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(&doc)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(doc)
    })
}

/// Clear the stored system layer, returning the document that was there.
pub fn clear_system(state_dir: &Path) -> anyhow::Result<Option<SystemLayerDoc>> {
    crate::fsutil::with_file_lock(&system_lock_path(state_dir), || {
        let doc = read_system(state_dir)?;
        if doc.is_some() {
            let path = system_path(state_dir);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to remove {}", path.display()));
                }
            }
        }
        Ok(doc)
    })
}

/// Merge the stored system layer into `bundle` ahead of expansion
/// and compilation. A no-op without a stored layer. Every enforcement
/// compile path calls this so the kernel, `netd`, and snapshots all
/// see the same governed bundle.
pub fn merge_system(state_dir: &Path, bundle: &mut RawPolicyBundle) -> anyhow::Result<()> {
    if let Some(doc) = read_system(state_dir)? {
        bundle.layers.insert(Layer::System, doc.layer);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/network/layers.rs"]
mod tests;
