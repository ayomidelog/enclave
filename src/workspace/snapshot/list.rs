use super::*;

pub fn list_workspace_snapshots(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<Vec<WorkspaceSnapshotInfo>> {
    with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;

        let workspace_dir = PathBuf::from(&workspace.workspace_path);
        let workspace_dir =
            crate::fsutil::ensure_path_within(&workspace_dir, &workspace_dir, "workspace path")?;
        let snapshots_root = crate::fsutil::ensure_path_within(
            &workspace_dir,
            &snapshots_root(workspace),
            "snapshots root",
        )?;
        if !snapshots_root.exists() {
            return Ok(Vec::new());
        }
        let out = scan_snapshot_metadata(&workspace_dir, &snapshots_root)?;
        let measured = super::sizes::sizes(
            &out.iter()
                .map(|(snapshot, path)| (snapshot.name.clone(), path.clone()))
                .collect::<Vec<_>>(),
        )?;
        let mut found: Vec<WorkspaceSnapshotInfo> = out
            .into_iter()
            .map(|(snapshot, path)| {
                let sizes = measured.get(&snapshot.name).cloned().unwrap_or_default();
                WorkspaceSnapshotInfo {
                    name: snapshot.name,
                    created_at: snapshot.created_at,
                    path: path.to_string_lossy().to_string(),
                    labels: snapshot.labels,
                    keep: snapshot.keep,
                    ttl_secs: snapshot.ttl_secs,
                    total_bytes: Some(sizes.total_bytes),
                    unique_bytes: Some(sizes.unique_bytes),
                    shared_bytes: Some(sizes.shared_bytes),
                }
            })
            .collect();
        found.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    })
}

pub fn count_project_snapshots(state_dir: &Path, project: &str) -> Result<usize> {
    with_registry(state_dir, |registry| {
        let mut total = 0;
        for sandbox in registry.sandboxes.values() {
            if crate::project::sandbox_project(&sandbox.metadata) != project {
                continue;
            }
            for workspace in sandbox.workspaces.values() {
                let root = snapshots_root(workspace);
                let Ok(entries) = fs::read_dir(root) else {
                    continue;
                };
                total += entries
                    .flatten()
                    .filter(|entry| {
                        !entry.file_name().to_string_lossy().starts_with('.')
                            && entry
                                .file_type()
                                .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
                    })
                    .count();
            }
        }
        Ok(total)
    })
}

pub fn gc_workspace_snapshots(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    keep: usize,
    max_age_secs: Option<u64>,
) -> Result<Vec<WorkspaceSnapshotInfo>> {
    let workspace =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let all = list_workspace_snapshots(state_dir, sandbox_selector, workspace_selector)?;
    let now = Utc::now();
    let mut pinned = Vec::new();
    let mut retained = Vec::new();
    let mut to_remove = Vec::new();
    for snapshot in all {
        if snapshot.keep {
            pinned.push(snapshot);
            continue;
        }
        let created = chrono::DateTime::parse_from_rfc3339(&snapshot.created_at)
            .ok()
            .map(|time| time.with_timezone(&Utc));
        let age = created.map(|time| (now - time).num_seconds().max(0) as u64);
        let expired = age.is_some_and(|age| {
            snapshot.ttl_secs.is_some_and(|ttl| age >= ttl)
                || max_age_secs.is_some_and(|max_age| age >= max_age)
        });
        if expired {
            to_remove.push(snapshot);
        } else {
            retained.push(snapshot);
        }
    }
    newest_first(&mut retained);
    if retained.len() > keep {
        to_remove.extend(retained.split_off(keep));
    }
    drop(pinned);
    if to_remove.is_empty() {
        return Ok(Vec::new());
    }
    let worker_count = to_remove.len().min(4);
    let chunk_size = to_remove.len().div_ceil(worker_count);
    let chunks = to_remove
        .chunks(chunk_size)
        .map(|chunk| chunk.to_vec())
        .collect::<Vec<_>>();
    let state_dir = state_dir.to_path_buf();
    let results = thread::scope(|scope| {
        let handles = chunks
            .into_iter()
            .map(|chunk| {
                let state_dir = state_dir.clone();
                let workspace = workspace.clone();
                scope.spawn(move || {
                    let mut removed = Vec::with_capacity(chunk.len());
                    for snapshot in chunk {
                        crate::plugin::storage::delete_snapshot(
                            &state_dir,
                            &workspace,
                            &snapshot.name,
                        )?;
                        let path = PathBuf::from(&snapshot.path);
                        if let Err(error) = fs::remove_dir_all(&path) {
                            if error.kind() != std::io::ErrorKind::NotFound {
                                return Err(error).with_context(|| {
                                    format!("failed to remove snapshot {}", path.display())
                                });
                            }
                        }
                        removed.push(snapshot);
                    }
                    Ok::<_, anyhow::Error>(removed)
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .map_err(|_| anyhow!("snapshot garbage collection worker panicked"))?
            })
            .collect::<Result<Vec<_>>>()
    })?;
    Ok(results.into_iter().flatten().collect())
}

/// Order snapshots newest first.
///
/// The name breaks a tie on creation time so the choice is deterministic for two
/// snapshots that record the same time, which an imported archive can: it keeps
/// the creation time it was exported with rather than the time it was imported. A
/// default name embeds the creation time, so the name order agrees with the time
/// order for everything Enclave creates itself.
pub(crate) fn newest_first(snapshots: &mut [WorkspaceSnapshotInfo]) {
    snapshots.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.name.cmp(&a.name))
    });
}

/// Scan snapshot directories reading only `snapshot.json` metadata (no tree
/// inventory). Shared by the full listing and the create path's
/// previous-snapshot lookup, which must not walk every snapshot's trees.
pub(crate) fn scan_snapshot_metadata(
    workspace_dir: &Path,
    snapshots_root: &Path,
) -> Result<Vec<(SnapshotMetadata, PathBuf)>> {
    let mut out: Vec<(SnapshotMetadata, PathBuf)> = Vec::new();
    if !snapshots_root.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(snapshots_root)
        .with_context(|| format!("failed to read {}", snapshots_root.display()))?
    {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let metadata_path = path.join("snapshot.json");
        let snapshot = if metadata_path.exists() {
            let raw = match fs::read_to_string(&metadata_path) {
                Ok(raw) => raw,
                // Vanished between listing and reading (concurrent delete):
                // skip it instead of failing the whole list call.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to read {}", metadata_path.display()));
                }
            };
            serde_json::from_str::<SnapshotMetadata>(&raw)
                .with_context(|| format!("failed to parse {}", metadata_path.display()))?
        } else {
            SnapshotMetadata {
                name: entry.file_name().to_string_lossy().to_string(),
                created_at: "<unknown>".to_string(),
                digest: None,
                format_version: 0,
                labels: Default::default(),
                keep: false,
                ttl_secs: None,
            }
        };
        out.push((snapshot, path));
    }
    let _ = workspace_dir;
    Ok(out)
}

/// The newest existing snapshot's directory for a workspace, metadata only.
pub(crate) fn newest_snapshot_dir(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    exclude_name: &str,
) -> Result<Option<PathBuf>> {
    crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| anyhow::anyhow!("workspace '{}' not found", workspace_id))?;
        let workspace_dir = PathBuf::from(&workspace.workspace_path);
        let workspace_dir =
            crate::fsutil::ensure_path_within(&workspace_dir, &workspace_dir, "workspace path")?;
        let root = crate::fsutil::ensure_path_within(
            &workspace_dir,
            &snapshots_root(workspace),
            "snapshots root",
        )?;
        let mut scanned = scan_snapshot_metadata(&workspace_dir, &root)?;
        scanned.retain(|(metadata, _)| metadata.name != exclude_name);
        scanned.sort_by(|a, b| {
            b.0.created_at
                .cmp(&a.0.created_at)
                .then_with(|| b.0.name.cmp(&a.0.name))
        });
        Ok(scanned.into_iter().next().map(|(_, path)| path))
    })
}
