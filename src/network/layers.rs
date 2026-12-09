//! Governance layers above the workspace document.
//!
//! The engine already walks every layer with deny-anywhere-first, so
//! governance is storage plus merge: system and per-project layer
//! documents live beside the workspace documents, and every apply
//! merges them (plus the workspace's pinned template layer) under
//! the workspace bundle before profiles expand and the policy
//! compiles. Workspace documents still reject non-workspace layers;
//! only these APIs write the system and project ones.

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

/// The stored project layer: operator intent plus a generation,
/// mirroring the system layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectLayerDoc {
    pub generation: u64,
    pub layer: RawLayerDocument,
}

fn project_dir(state_dir: &Path) -> PathBuf {
    layers_dir(state_dir).join("project")
}

fn project_path(state_dir: &Path, project: &str) -> PathBuf {
    project_dir(state_dir).join(format!("{project}.json"))
}

fn project_lock_path(state_dir: &Path) -> PathBuf {
    project_dir(state_dir).join("project.lock")
}

/// Read the stored project layer, or `None` when none governs.
pub fn read_project(state_dir: &Path, project: &str) -> anyhow::Result<Option<ProjectLayerDoc>> {
    crate::project::validate_shared_project_name(project)?;
    let path = project_path(state_dir, project);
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

/// Validate a project layer the way the store consumes it.
pub fn validate_project(layer: &RawLayerDocument) -> anyhow::Result<()> {
    LayerPolicy::parse(
        layer.clone(),
        Layer::Project,
        EnforcementLevel::Ip,
        AdminFlags::default(),
    )
    .map_err(|error| anyhow::anyhow!("invalid project layer: {error}"))?;
    Ok(())
}

/// Store the project layer under a lock, bumping its generation.
pub fn store_project(
    state_dir: &Path,
    project: &str,
    layer: RawLayerDocument,
) -> anyhow::Result<ProjectLayerDoc> {
    crate::project::validate_shared_project_name(project)?;
    validate_project(&layer)?;
    std::fs::create_dir_all(project_dir(state_dir))
        .with_context(|| format!("failed to create {}", project_dir(state_dir).display()))?;
    crate::fsutil::with_file_lock(&project_lock_path(state_dir), || {
        let generation = read_project(state_dir, project)?
            .map(|doc| doc.generation.saturating_add(1))
            .unwrap_or(1)
            .max(1);
        let doc = ProjectLayerDoc { generation, layer };
        let path = project_path(state_dir, project);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(&doc)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(doc)
    })
}

/// Clear the stored project layer, returning what was there.
pub fn clear_project(state_dir: &Path, project: &str) -> anyhow::Result<Option<ProjectLayerDoc>> {
    crate::project::validate_shared_project_name(project)?;
    crate::fsutil::with_file_lock(&project_lock_path(state_dir), || {
        let doc = read_project(state_dir, project)?;
        if doc.is_some() {
            let path = project_path(state_dir, project);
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

/// Merge the stored project layer into `bundle`. A no-op without one.
pub fn merge_project(
    state_dir: &Path,
    project: &str,
    bundle: &mut RawPolicyBundle,
) -> anyhow::Result<()> {
    if let Some(doc) = read_project(state_dir, project)? {
        bundle.layers.insert(Layer::Project, doc.layer);
    }
    Ok(())
}

/// Merge a pinned template layer into `bundle`. The caller pins the
/// workspace's own template version; template moves report as drift,
/// never merge silently.
pub fn merge_template_layer(bundle: &mut RawPolicyBundle, layer: RawLayerDocument) {
    bundle.layers.insert(Layer::Template, layer);
}

/// One workspace's governance inputs: owning project plus the pinned
/// template layer, when the workspace came from a template that
/// carries one.
pub struct WorkspaceGovernance {
    pub project: String,
    pub template: Option<RawLayerDocument>,
}

/// Resolve governance by workspace path: sandbox membership names the
/// project; the recorded template ref pins the template layer. A
/// template that vanished (or whose digest moved under its version)
/// fails loud: enforcement must never silently narrow or widen.
pub fn governance_for_workspace(
    state_dir: &Path,
    workspace_path: &Path,
) -> anyhow::Result<WorkspaceGovernance> {
    let wanted = workspace_path.to_string_lossy();
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.workspace_path.as_str() == wanted {
                    hit = Some((
                        crate::project::sandbox_project(&sandbox.metadata),
                        workspace.template.clone(),
                    ));
                    break;
                }
            }
        }
        Ok(hit)
    })?;
    let (project, template) =
        found.unwrap_or_else(|| (crate::project::DEFAULT_PROJECT.to_string(), None));
    Ok(WorkspaceGovernance {
        project,
        template: template
            .map(|reference| pinned_template_layer(state_dir, &reference))
            .transpose()?
            .flatten(),
    })
}

/// Resolve governance by workspace IP, for push paths that only know
/// the address. Unknown addresses read as the default project.
pub fn governance_for_ip(
    state_dir: &Path,
    workspace_ip: std::net::IpAddr,
) -> anyhow::Result<WorkspaceGovernance> {
    let wanted = workspace_ip.to_string();
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(wanted.as_str()) {
                    hit = Some((
                        crate::project::sandbox_project(&sandbox.metadata),
                        workspace.template.clone(),
                    ));
                    break;
                }
            }
        }
        Ok(hit)
    })?;
    let (project, template) =
        found.unwrap_or_else(|| (crate::project::DEFAULT_PROJECT.to_string(), None));
    Ok(WorkspaceGovernance {
        project,
        template: template
            .map(|reference| pinned_template_layer(state_dir, &reference))
            .transpose()?
            .flatten(),
    })
}

/// Read the pinned template's network layer, verifying the recorded
/// digest when the ref carries one. `None` when the template carries
/// no network layer; errors when the pinned version is gone or moved.
fn pinned_template_layer(
    state_dir: &Path,
    reference: &crate::workspace::TemplateRef,
) -> anyhow::Result<Option<RawLayerDocument>> {
    let manifest =
        crate::workspace::get_template(state_dir, &reference.name, &reference.version, None)
            .with_context(|| {
                format!(
                    "template '{}@{}' unresolvable",
                    reference.name, reference.version
                )
            })?;
    if !reference.digest.is_empty() {
        let current = crate::workspace::manifest_digest(&manifest);
        if current != reference.digest {
            anyhow::bail!(
                "template '{}@{}' changed under its version (drift); re-pin before applying",
                reference.name,
                reference.version
            );
        }
    }
    Ok(manifest.workspace.netpolicy_layer.clone())
}

/// Two-person rule for system-scope writes (system layer, emergency
/// block): `params` must name an `approved_by` uid who admins the
/// default project and differs from the actor. Single-user boxes
/// (no default-project members) skip approval: no second admin
/// exists, and the actor's admin grant is the approval.
pub fn require_system_approval(state_dir: &Path, params: &serde_json::Value) -> anyhow::Result<()> {
    let catalog = crate::project::ProjectCatalog::load(state_dir)?;
    let members = catalog
        .get(crate::project::DEFAULT_PROJECT)
        .map(|project| project.members)
        .unwrap_or_default();
    if members.is_empty() {
        return Ok(());
    }
    let approver = params
        .get("approved_by")
        .and_then(|value| value.as_u64())
        .and_then(|uid| u32::try_from(uid).ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "system changes need 'approved_by': a default-project admin uid distinct from the actor"
            )
        })?;
    if crate::operation::actor().is_some_and(|actor| actor == approver) {
        anyhow::bail!("approval must come from a different admin than the actor");
    }
    if catalog.role_for(crate::project::DEFAULT_PROJECT, approver)
        != Some(crate::project::ProjectRole::Admin)
    {
        anyhow::bail!("uid {approver} is not a default-project admin");
    }
    Ok(())
}

/// Merge full governance into `bundle`: system, then the workspace's
/// project, then its pinned template layer. Every enforcement compile
/// path merges through here so the kernel, `netd`, and reports all
/// see the same governed bundle.
pub fn merge_governance(
    state_dir: &Path,
    bundle: &mut RawPolicyBundle,
    project: &str,
    template: Option<&RawLayerDocument>,
) -> anyhow::Result<()> {
    merge_system(state_dir, bundle)?;
    merge_project(state_dir, project, bundle)?;
    if let Some(layer) = template {
        merge_template_layer(bundle, layer.clone());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/network/layers.rs"]
mod tests;
