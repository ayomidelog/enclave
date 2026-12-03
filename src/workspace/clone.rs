use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Context, Result};

use crate::registry::with_registry;

use super::control::resolve_workspace_id;
use super::{
    create_workspace_snapshot_unmirrored, create_workspace_with_options, destroy_workspace,
    list_workspaces, restore_workspace_snapshot, workspace_metadata, WorkspaceCreateOptions,
    WorkspaceMetadata,
};

static CLONE_SOURCES: OnceLock<Mutex<BTreeSet<(String, String)>>> = OnceLock::new();

fn clone_sources() -> &'static Mutex<BTreeSet<(String, String)>> {
    CLONE_SOURCES.get_or_init(|| Mutex::new(BTreeSet::new()))
}

pub(crate) fn register_clone_source(sandbox_id: &str, workspace_id: &str) {
    let mut sources = clone_sources()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    sources.insert((sandbox_id.to_string(), workspace_id.to_string()));
}

pub(crate) fn unregister_clone_source(sandbox_id: &str, workspace_id: &str) {
    let mut sources = clone_sources()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    sources.remove(&(sandbox_id.to_string(), workspace_id.to_string()));
}

pub(crate) fn clone_source_busy(sandbox_id: &str, workspace_id: &str) -> bool {
    let sources = clone_sources()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    sources.contains(&(sandbox_id.to_string(), workspace_id.to_string()))
}

pub fn clone_workspace(
    state_dir: &Path,
    sandbox_selector: &str,
    source_selector: &str,
    new_name: &str,
    from_snapshot: Option<&str>,
) -> Result<WorkspaceMetadata> {
    crate::operation::check_cancelled()?;
    let source = workspace_metadata(state_dir, sandbox_selector, source_selector)?;
    register_clone_source(&source.sandbox_id, &source.id);
    if new_name.is_empty() {
        unregister_clone_source(&source.sandbox_id, &source.id);
        bail!("clone target name must not be empty");
    }
    if list_workspaces(state_dir, Some(&source.sandbox_id))?
        .iter()
        .any(|workspace| workspace.name == new_name)
    {
        unregister_clone_source(&source.sandbox_id, &source.id);
        bail!("workspace '{}' already exists", new_name);
    }
    if let Some(name) = from_snapshot {
        if let Err(error) = crate::plugin::storage::ensure_snapshot_local(state_dir, &source, name)
        {
            unregister_clone_source(&source.sandbox_id, &source.id);
            return Err(error);
        }
    }

    let generated_snapshot = from_snapshot.is_none();
    let snapshot_name = from_snapshot.map(str::to_string).unwrap_or_else(|| {
        format!(
            "clone-{}-{}",
            new_name,
            &uuid::Uuid::new_v4().to_string()[..8]
        )
    });
    let snapshot = if generated_snapshot {
        Some(create_workspace_snapshot_unmirrored(
            state_dir,
            &source.sandbox_id,
            &source.id,
            Some(&snapshot_name),
        )?)
    } else {
        None
    };

    crate::operation::check_cancelled()?;
    let network_policy =
        crate::network::policy::WorkspaceNetworkPolicy::read(Path::new(&source.workspace_path))?;
    let created = create_workspace_with_options(
        state_dir,
        &source.sandbox_id,
        new_name,
        WorkspaceCreateOptions {
            limits: source.limits.clone(),
            home_mount_source: None,
            auth_providers: source.auth_providers.clone(),
            owner: source.owner.clone(),
            env_tokens: source.env_tokens.clone(),
            published_ports: Vec::new(),
            clear_tmp_on_restart: source.clear_tmp_on_restart,
            keep_running: source.keep_running,
            snapshot_policy: source.snapshot_policy.clone(),
            cloned_from: Some(crate::workspace::ClonedFrom {
                sandbox_id: source.sandbox_id.clone(),
                workspace_id: source.id.clone(),
                snapshot: Some(snapshot_name.clone()),
                template: None,
            }),
            template: source.template.clone(),
            idle_stop_after_secs: source.idle_stop_after_secs,
            destroy_after_secs: source.destroy_after_secs,
            network_policy,
        },
    );

    let mut target = match created {
        Ok(target) => target,
        Err(error) => {
            if let Some(snapshot) = snapshot.as_ref() {
                let _ = std::fs::remove_dir_all(&snapshot.path);
            }
            unregister_clone_source(&source.sandbox_id, &source.id);
            return Err(error);
        }
    };

    let snapshot_source = snapshot
        .as_ref()
        .map(|snapshot| PathBuf::from(&snapshot.path))
        .or_else(|| {
            super::snapshot::snapshot_path(&source, &snapshot_name)
                .exists()
                .then(|| super::snapshot::snapshot_path(&source, &snapshot_name))
        })
        .ok_or_else(|| anyhow::anyhow!("snapshot '{}' was not found", snapshot_name))?;
    let target_snapshot = super::snapshot::snapshot_path(&target, &snapshot_name);
    if let Err(error) = crate::operation::check_cancelled()
        .and_then(|_| super::snapshot::copy_dir_recursive(&snapshot_source, &target_snapshot))
    {
        let _ = destroy_workspace(state_dir, &target.sandbox_id, &target.id);
        if let Some(snapshot) = snapshot.as_ref() {
            let _ = std::fs::remove_dir_all(&snapshot.path);
        }
        unregister_clone_source(&source.sandbox_id, &source.id);
        return Err(error).context("failed to stage the clone snapshot");
    }
    let restore =
        restore_workspace_snapshot(state_dir, &target.sandbox_id, &target.id, &snapshot_name);
    let _ = std::fs::remove_dir_all(&target_snapshot);
    if let Err(error) = restore {
        let _ = destroy_workspace(state_dir, &target.sandbox_id, &target.id);
        if let Some(snapshot) = snapshot.as_ref() {
            let _ = std::fs::remove_dir_all(&snapshot.path);
        }
        unregister_clone_source(&source.sandbox_id, &source.id);
        return Err(error).context("failed to seed the cloned workspace");
    }

    if let Some(snapshot) = snapshot {
        remove_snapshot_directory(state_dir, &source, &snapshot.path)?;
    }
    target = workspace_metadata(state_dir, &target.sandbox_id, &target.id)?;
    unregister_clone_source(&source.sandbox_id, &source.id);
    Ok(target)
}

pub fn clone_count(
    state_dir: &Path,
    sandbox_selector: &str,
    source_selector: &str,
    names: &[String],
    keep_partial: bool,
) -> Result<Vec<WorkspaceMetadata>> {
    if names.is_empty() {
        bail!("clone requires at least one target name");
    }
    let mut created = Vec::new();
    for name in names {
        crate::operation::check_cancelled()?;
        match clone_workspace(state_dir, sandbox_selector, source_selector, name, None) {
            Ok(metadata) => created.push(metadata),
            Err(error) => {
                if !keep_partial {
                    for metadata in &created {
                        let _ = destroy_workspace(state_dir, &metadata.sandbox_id, &metadata.id);
                    }
                }
                return Err(error);
            }
        }
    }
    Ok(created)
}

fn remove_snapshot_directory(
    state_dir: &Path,
    workspace: &WorkspaceMetadata,
    snapshot_path: &str,
) -> Result<()> {
    let root = Path::new(&workspace.workspace_path).join("snapshots");
    let snapshot = PathBuf::from(snapshot_path);
    let snapshot = crate::fsutil::ensure_path_within(&root, &snapshot, "snapshot path")?;
    let current = with_registry(state_dir, |registry| {
        let sandbox = registry
            .sandboxes
            .get(&workspace.sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox {} not found", workspace.sandbox_id))?;
        resolve_workspace_id(sandbox, &workspace.id)
    })?;
    if current != workspace.id {
        bail!("workspace changed while removing its clone snapshot");
    }
    std::fs::remove_dir_all(&snapshot)
        .with_context(|| format!("failed to remove snapshot {}", snapshot.display()))
}
