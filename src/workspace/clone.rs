use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Context, Result};

use crate::registry::with_registry;

use super::control::resolve_workspace_id;
use super::{
    create_workspace_snapshot_unmirrored, create_workspace_with_options, destroy_workspace,
    list_workspaces, workspace_metadata, WorkspaceCreateOptions, WorkspaceMetadata,
};

static CLONE_SOURCES: OnceLock<Mutex<BTreeMap<(String, String), usize>>> = OnceLock::new();

fn clone_sources() -> &'static Mutex<BTreeMap<(String, String), usize>> {
    CLONE_SOURCES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Cross-process clone-source marker: the in-process set cannot stop a
/// destroy in another process from deleting the source mid-copy, so the
/// guard also creates this file in the source workspace directory and
/// destroy checks for it. Stale markers from a crashed clone are the
/// operator-visible residue (same in-progress-creation marker family).
const CLONE_SOURCE_MARKER: &str = ".clone-source-active";

struct CloneSourceGuard {
    sandbox_id: String,
    workspace_id: String,
    marker_path: PathBuf,
}

impl CloneSourceGuard {
    fn register(source: &WorkspaceMetadata) -> Self {
        // Refcounted: concurrent clones of the same source must not let
        // the first finisher unregister the guard while the second is
        // still copying - a destroy could then delete the source mid-clone.
        *clone_sources()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry((source.sandbox_id.clone(), source.id.clone()))
            .or_insert(0) += 1;
        let marker_path = Path::new(&source.workspace_path).join(CLONE_SOURCE_MARKER);
        // Best-effort: create_new so a racing clone in another process does
        // not clobber; failure to write the marker only weakens the guard
        // to process-local, never fails the clone.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker_path);
        Self {
            sandbox_id: source.sandbox_id.clone(),
            workspace_id: source.id.clone(),
            marker_path,
        }
    }
}

impl Drop for CloneSourceGuard {
    fn drop(&mut self) {
        let key = (self.sandbox_id.clone(), self.workspace_id.clone());
        let mut sources = clone_sources().lock().unwrap_or_else(|e| e.into_inner());
        let drained = match sources.get_mut(&key) {
            Some(count) => {
                *count -= 1;
                *count == 0
            }
            None => true,
        };
        if drained {
            sources.remove(&key);
            drop(sources);
            // Only the last guard removes the marker: an earlier finisher
            // must leave it for the clones still running. The path is
            // always known (not creator-only) so the last dropper can
            // remove it even if another guard created it.
            let _ = std::fs::remove_file(&self.marker_path);
        }
    }
}

pub(crate) fn clone_source_busy(sandbox_id: &str, workspace_id: &str) -> bool {
    let sources = clone_sources()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    sources.contains_key(&(sandbox_id.to_string(), workspace_id.to_string()))
}

/// Cross-process busy check by workspace directory (marker file), for
/// destroy paths that run outside this process's clone registry.
pub(crate) fn clone_source_busy_at(workspace_path: &Path) -> bool {
    workspace_path.join(CLONE_SOURCE_MARKER).exists()
}

#[derive(Debug, Clone, Default)]
pub struct CloneOptions {
    pub from_snapshot: Option<String>,
    pub quiesce: bool,
    pub limits: super::WorkspaceLimitsUpdate,
}

pub fn clone_workspace(
    state_dir: &Path,
    sandbox_selector: &str,
    source_selector: &str,
    new_name: &str,
    options: CloneOptions,
) -> Result<WorkspaceMetadata> {
    crate::operation::check_cancelled()?;
    let from_snapshot = options.from_snapshot.as_deref();
    let source = workspace_metadata(state_dir, sandbox_selector, source_selector)?;
    let _source_guard = CloneSourceGuard::register(&source);
    if new_name.is_empty() {
        bail!("clone target name must not be empty");
    }
    if list_workspaces(state_dir, Some(&source.sandbox_id))?
        .iter()
        .any(|workspace| workspace.name == new_name)
    {
        bail!("workspace '{}' already exists", new_name);
    }
    if let Some(name) = from_snapshot {
        crate::plugin::storage::ensure_snapshot_local(state_dir, &source, name)?;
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
            super::SnapshotOptions {
                quiesce: options.quiesce,
                ..super::SnapshotOptions::default()
            },
        )?)
    } else {
        None
    };

    crate::operation::check_cancelled()?;
    let network_policy =
        crate::network::policy::WorkspaceNetworkPolicy::read(Path::new(&source.workspace_path))?;
    let netpolicy = crate::network::policy_doc::read_doc(Path::new(&source.workspace_path))?
        .map(|doc| (doc.bundle, doc.preset));
    let mut limits = source.limits.clone();
    limits.apply_update(&options.limits)?;
    let created = create_workspace_with_options(
        state_dir,
        &source.sandbox_id,
        new_name,
        WorkspaceCreateOptions {
            limits,
            home_mount_source: None,
            auth_providers: source.auth_providers.clone(),
            owner: source.owner.clone(),
            env_tokens: source.env_tokens.clone(),
            published_ports: source.published_ports.clone(),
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
            netpolicy,
        },
    );

    let mut target = match created {
        Ok(target) => target,
        Err(error) => {
            if let Some(snapshot) = snapshot.as_ref() {
                let _ = std::fs::remove_dir_all(&snapshot.path);
            }
            return Err(error);
        }
    };

    // Restore straight from the source snapshot: staging a full copy under
    // the target first (then deleting it) doubled the clone's IO. The
    // source snapshot is sealed/read-only and verifies by digest on use.
    if snapshot.is_none() && !super::snapshot::snapshot_path(&source, &snapshot_name).exists() {
        let _ = destroy_workspace(state_dir, &target.sandbox_id, &target.id);
        return Err(anyhow::anyhow!(
            "snapshot '{}' was not found",
            snapshot_name
        ));
    }
    let restore = crate::workspace::restore_workspace_snapshot_from(
        state_dir,
        &target.sandbox_id,
        &target.id,
        &snapshot_name,
        &source.sandbox_id,
        &source.id,
    );
    if let Err(error) = restore {
        let _ = destroy_workspace(state_dir, &target.sandbox_id, &target.id);
        if let Some(snapshot) = snapshot.as_ref() {
            let _ = std::fs::remove_dir_all(&snapshot.path);
        }
        return Err(error).context("failed to seed the cloned workspace");
    }

    if let Some(snapshot) = snapshot {
        remove_snapshot_directory(state_dir, &source, &snapshot.path)?;
    }
    target = workspace_metadata(state_dir, &target.sandbox_id, &target.id)?;
    Ok(target)
}

pub fn clone_count(
    state_dir: &Path,
    sandbox_selector: &str,
    source_selector: &str,
    names: &[String],
    keep_partial: bool,
    options: &CloneOptions,
) -> Result<Vec<WorkspaceMetadata>> {
    if names.is_empty() {
        bail!("clone requires at least one target name");
    }
    let mut created = Vec::new();
    for name in names {
        crate::operation::check_cancelled()?;
        match clone_workspace(
            state_dir,
            sandbox_selector,
            source_selector,
            name,
            options.clone(),
        ) {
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
