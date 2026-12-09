//! Interception CA attachment: which workspaces trust which project CA.
//!
//! Attaching records the workspace's project CA and injects its public
//! bundle into the workspace rootfs (system store drop-in plus the
//! ecosystem env vars exec sets). The private key never crosses: only
//! the public bundle is copied, read-only trust for TLS clients.
//!
//! Injection runs on attach, on start (stopped workspaces record the
//! intent), and on rotation (the bundle changed). Detach removes the
//! record and the injected file. Running `update-ca-certificates`
//! inside the workspace is deliberately out of scope: no verified
//! runtime helper exists, and arbitrary exec from attach would be the
//! wrong substrate — env vars carry the ecosystems that ignore the
//! system store instead.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// In-workspace bundle path, below the system store drop-in dir.
fn bundle_name(project: &str) -> String {
    format!("enclave-{project}.crt")
}

/// Absolute bundle path as workspace processes see it.
pub fn bundle_path_in_workspace(project: &str) -> String {
    format!("/usr/local/share/ca-certificates/{}", bundle_name(project))
}

/// Ecosystems that honor a bundle file over env, per project CA.
/// SSL_CERT_DIR is absent on purpose: a directory needs hashed links
/// (`c_rehash`), which injection cannot honestly provide.
pub fn bundle_env(project: &str) -> Vec<(String, String)> {
    let path = bundle_path_in_workspace(project);
    [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "GIT_SSL_CAINFO",
        "PIP_CERT",
        "CARGO_HTTP_CAINFO",
        "AWS_CA_BUNDLE",
        "DENO_CERT",
    ]
    .iter()
    .map(|name| (name.to_string(), path.clone()))
    .collect()
}

/// One workspace's CA attachment, stored beside its policy document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaAttachment {
    pub project: String,
    pub attached_at: String,
}

fn attach_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-ca.json")
}

/// Read the workspace's attachment, or `None` when detached.
pub fn read_attachment(workspace_path: &Path) -> Result<Option<CaAttachment>> {
    match std::fs::read(attach_path(workspace_path)) {
        Ok(raw) => Ok(Some(
            serde_json::from_slice(&raw).with_context(|| "failed to parse CA attachment")?,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| "failed to read CA attachment"),
    }
}

/// Attach the workspace to its sandbox's project CA: ensure the CA,
/// record the attachment, and inject the bundle into a live rootfs.
/// Stopped workspaces record only; the start hook injects. Returns the
/// attachment plus the workspace path for the caller.
pub fn attach(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    rootfs: Option<&Path>,
) -> Result<(PathBuf, CaAttachment)> {
    let (workspace_path, project) =
        resolve_workspace_project(state_dir, sandbox_selector, workspace_selector)?;
    let ca_dir = crate::project::project_root(state_dir, &project);
    enclave_ca::ensure_ca(&ca_dir)
        .with_context(|| format!("failed to ensure CA for project '{project}'"))?;
    let attachment = CaAttachment {
        project: project.clone(),
        attached_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    crate::fsutil::write_file_atomic(
        &attach_path(&workspace_path),
        &serde_json::to_vec_pretty(&attachment)?,
        0o600,
    )
    .with_context(|| "failed to write CA attachment")?;
    if let Some(rootfs) = rootfs {
        inject_bundle(state_dir, &project, rootfs)?;
    }
    Ok((workspace_path, attachment))
}

/// Resolve selectors to the workspace path and its sandbox's project.
fn resolve_workspace_project(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<(PathBuf, String)> {
    crate::registry::with_registry(state_dir, |registry| {
        let sandbox = registry
            .sandboxes
            .values()
            .find(|sandbox| {
                sandbox.metadata.id == sandbox_selector || sandbox.metadata.name == sandbox_selector
            })
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_selector}' not found"))?;
        let workspace = sandbox
            .workspaces
            .values()
            .find(|workspace| {
                workspace.id == workspace_selector || workspace.name == workspace_selector
            })
            .ok_or_else(|| anyhow::anyhow!("workspace '{workspace_selector}' not found"))?;
        Ok((
            PathBuf::from(&workspace.workspace_path),
            crate::project::sandbox_project(&sandbox.metadata),
        ))
    })
}

/// Detach: drop the record and remove the injected bundle from a live
/// rootfs. A stopped workspace keeps a stale file until it starts
/// again without the attachment — harmless, since nothing references
/// a bundle no record points at.
pub fn detach(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    rootfs: Option<&Path>,
) -> Result<Option<CaAttachment>> {
    let (workspace_path, _) =
        resolve_workspace_project(state_dir, sandbox_selector, workspace_selector)?;
    let attachment = read_attachment(&workspace_path)?;
    let path = attach_path(&workspace_path);
    match std::fs::remove_file(&path) {
        Ok(()) | Err(_) => {}
    }
    if let (Some(attachment), Some(rootfs)) = (attachment.as_ref(), rootfs) {
        let target =
            rootfs.join(bundle_path_in_workspace(&attachment.project).trim_start_matches('/'));
        let _ = std::fs::remove_file(&target);
    }
    Ok(attachment)
}

/// Inject the project's bundle into `rootfs` when the workspace is
/// attached to that project. The start hook and rotation call this;
/// unattached workspaces are a silent no-op.
pub fn inject_if_attached(state_dir: &Path, workspace_path: &Path, rootfs: &Path) -> Result<()> {
    let Some(attachment) = read_attachment(workspace_path)? else {
        return Ok(());
    };
    inject_bundle(state_dir, &attachment.project, rootfs)
}

/// Copy the project's trust bundle into the rootfs trust drop-in dir.
fn inject_bundle(state_dir: &Path, project: &str, rootfs: &Path) -> Result<()> {
    let ca_dir = crate::project::project_root(state_dir, project);
    let bundle = enclave_ca::trust_bundle(&ca_dir)
        .with_context(|| format!("no CA provisioned for project '{project}'; attach first"))?;
    let target = rootfs.join(bundle_path_in_workspace(project).trim_start_matches('/'));
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    crate::fsutil::write_file_atomic(&target, bundle.as_bytes(), 0o644)
        .with_context(|| format!("failed to write {}", target.display()))?;
    Ok(())
}

/// Every attached workspace: (sandbox, workspace, project). Powers CA
/// status and rotation re-injection; one registry pass.
pub fn attached_workspaces(state_dir: &Path) -> Vec<(String, String, String)> {
    let found: Vec<(String, String, String)> =
        crate::registry::with_registry(state_dir, |registry| {
            let mut found = Vec::new();
            for sandbox in registry.sandboxes.values() {
                for workspace in sandbox.workspaces.values() {
                    let path = Path::new(&workspace.workspace_path);
                    if let Ok(Some(attachment)) = read_attachment(path) {
                        found.push((
                            sandbox.metadata.name.clone(),
                            workspace.name.clone(),
                            attachment.project.clone(),
                        ));
                    }
                }
            }
            Ok(found)
        })
        .unwrap_or_default();
    found
}

/// Env vars for workspace exec: the attached project's bundle file,
/// or nothing when detached. Caller-provided values win per name
/// (the exec layer enforces that).
pub fn exec_env(workspace_path: &Path) -> Vec<(String, String)> {
    match read_attachment(workspace_path) {
        Ok(Some(attachment)) => bundle_env(&attachment.project),
        _ => Vec::new(),
    }
}

/// Re-inject the project's bundle into every attached running
/// workspace (rotation changed the bytes). Stopped workspaces pick
/// it up at start. Returns workspaces re-injected; per-workspace
/// failures warn and the rest converge.
pub fn reinject_project(state_dir: &Path, project: &str) -> usize {
    let mut count = 0;
    let targets: Vec<(PathBuf, u32)> = crate::registry::with_registry(state_dir, |registry| {
        let mut targets = Vec::new();
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                let path = Path::new(&workspace.workspace_path);
                let attached = read_attachment(path)
                    .ok()
                    .flatten()
                    .is_some_and(|attachment| attachment.project == project);
                if !attached {
                    continue;
                }
                if let (true, Some(pid)) = (workspace.status.is_running(), workspace.runtime_pid) {
                    targets.push((PathBuf::from(format!("/proc/{pid}/root")), pid));
                }
            }
        }
        Ok(targets)
    })
    .unwrap_or_default();
    for (rootfs, pid) in targets {
        match inject_bundle(state_dir, project, &rootfs) {
            Ok(()) => count += 1,
            Err(error) => tracing::warn!("CA bundle re-injection into pid {pid} failed: {error:#}"),
        }
    }
    count
}

#[cfg(test)]
#[path = "../../tests/src/network/ca.rs"]
mod tests;
