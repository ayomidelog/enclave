use super::*;

pub fn create_workspace_snapshot(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: Option<&str>,
) -> Result<WorkspaceSnapshotInfo> {
    create_workspace_snapshot_with_options(
        state_dir,
        sandbox_selector,
        workspace_selector,
        snapshot_name,
        SnapshotOptions::default(),
    )
}

pub fn create_workspace_snapshot_with_options(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: Option<&str>,
    options: SnapshotOptions,
) -> Result<WorkspaceSnapshotInfo> {
    create_workspace_snapshot_inner(
        state_dir,
        sandbox_selector,
        workspace_selector,
        snapshot_name,
        options,
        true,
    )
}

pub(crate) fn create_workspace_snapshot_unmirrored(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: Option<&str>,
    options: SnapshotOptions,
) -> Result<WorkspaceSnapshotInfo> {
    create_workspace_snapshot_inner(
        state_dir,
        sandbox_selector,
        workspace_selector,
        snapshot_name,
        options,
        false,
    )
}

fn create_workspace_snapshot_inner(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: Option<&str>,
    options: SnapshotOptions,
    mirror: bool,
) -> Result<WorkspaceSnapshotInfo> {
    crate::operation::check_cancelled()?;
    let workspace = with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))
    })?;

    let auto_named = snapshot_name.is_none();
    let snapshot_name = snapshot_name
        .map(str::to_string)
        .unwrap_or_else(default_snapshot_name);
    validate_snapshot_name(&snapshot_name)?;
    options.validate()?;
    let workspace_dir = PathBuf::from(&workspace.workspace_path);
    let workspace_dir =
        crate::fsutil::ensure_path_within(&workspace_dir, &workspace_dir, "workspace path")?;

    let snapshots_dir = workspace_dir.join("snapshots");
    fs::create_dir_all(&snapshots_dir)
        .with_context(|| format!("failed to create {}", snapshots_dir.display()))?;
    // Exclusive creation: an exists-check followed by create_dir_all let two
    // concurrent same-name creators interleave copies into one tree (auto
    // names have one-second resolution, so same-second collisions were
    // deterministic). create_dir is atomic; the loser learns the name is
    // taken instead of corrupting the winner's snapshot.
    let mut snapshot_name = snapshot_name;
    let mut snapshot_dir = crate::fsutil::ensure_path_within(
        &workspace_dir,
        &snapshot_path(&workspace, &snapshot_name),
        "snapshot path",
    )?;
    match fs::create_dir(&snapshot_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !auto_named {
                bail!("snapshot '{}' already exists", snapshot_name);
            }
            // Auto names collide within the same second under concurrent
            // creators: suffix until one claims a free name.
            let mut claimed = false;
            for attempt in 2..=64u32 {
                let candidate = format!("{snapshot_name}-{attempt}");
                if candidate.len() > 63 {
                    break;
                }
                let candidate_dir = crate::fsutil::ensure_path_within(
                    &workspace_dir,
                    &snapshot_path(&workspace, &candidate),
                    "snapshot path",
                )?;
                match fs::create_dir(&candidate_dir) {
                    Ok(()) => {
                        snapshot_name = candidate;
                        snapshot_dir = candidate_dir;
                        claimed = true;
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("failed to create {}", candidate_dir.display())
                        });
                    }
                }
            }
            if !claimed {
                bail!("snapshot '{}' already exists", snapshot_name);
            }
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to create {}", snapshot_dir.display()));
        }
    }
    if options.quiesce {
        if let Err(error) = super::consistency::run_quiesce_hook(state_dir, &workspace) {
            // The claimed snapshot dir would otherwise leak empty and
            // block reuse of the name (the later cleanup only covers the
            // mounted-copy result).
            let _ = fs::remove_dir_all(&snapshot_dir);
            return Err(error);
        }
    }
    let snapshot_result = crate::workspace::with_workspace_storage_mounted(&workspace, || {
        let snapshot_fs = snapshot_dir.join("fs");
        let snapshot_home_upper = snapshot_dir.join("home-upper");
        let filesystem_path = crate::fsutil::ensure_path_within(
            &workspace_dir,
            Path::new(&workspace.filesystem_path),
            "workspace filesystem path",
        )?;
        let overlay_upper_path = crate::fsutil::ensure_path_within(
            &workspace_dir,
            Path::new(&workspace.overlay_home_upper_path),
            "workspace home upper path",
        )?;
        // Link unchanged files against the newest snapshot instead of copying
        // them again. The directory for this snapshot already exists but has
        // no metadata yet, so it is excluded: it would otherwise sort newest
        // and link against its own empty trees. A missing previous snapshot
        // (or a corrupt listing) just means a full copy, never a failed one.
        // Metadata-only lookup: the full listing inventories every
        // snapshot's trees for sizes, which this hot path does not need.
        let previous = super::list::newest_snapshot_dir(
            state_dir,
            sandbox_selector,
            workspace_selector,
            &snapshot_name,
        )
        .ok()
        .flatten();
        let previous_fs = previous.as_ref().map(|path| path.join("fs"));
        let previous_upper = previous.as_ref().map(|path| path.join("home-upper"));
        {
            let _freeze = super::consistency::FreezeGuard::for_workspace(&workspace)?;
            copy_dir_recursive(&filesystem_path, &snapshot_fs, previous_fs.as_deref())?;
            copy_dir_recursive(
                &overlay_upper_path,
                &snapshot_home_upper,
                previous_upper.as_deref(),
            )?;
            make_tree_read_only(&snapshot_fs)?;
            make_tree_read_only(&snapshot_home_upper)?;
        }

        let digest = crate::workspace::snapshot::hash::digest_tree(&[
            ("fs", &snapshot_fs),
            ("home-upper", &snapshot_home_upper),
        ])?;
        let metadata = SnapshotMetadata {
            name: snapshot_name.clone(),
            digest: Some(digest),
            format_version: super::SNAPSHOT_FORMAT_VERSION,
            // Millisecond precision, not seconds: two snapshots taken in the
            // same second would otherwise record the same creation time, and
            // garbage collection orders by that time. With seconds, keeping the
            // newest N could keep the older of two snapshots and delete the one
            // just taken. RFC3339 with milliseconds still sorts lexicographically.
            created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            labels: options.labels.clone(),
            keep: options.keep,
            ttl_secs: options.ttl_secs,
        };
        let metadata_path = snapshot_dir.join("snapshot.json");
        crate::fsutil::write_file_atomic(
            &metadata_path,
            serde_json::to_string_pretty(&metadata)?.as_bytes(),
            0o600,
        )
        .with_context(|| format!("failed to write {}", metadata_path.display()))?;
        if mirror {
            crate::plugin::storage::put_snapshot(
                state_dir,
                &workspace,
                &snapshot_name,
                &snapshot_dir,
            )?;
        }

        Ok::<WorkspaceSnapshotInfo, anyhow::Error>(WorkspaceSnapshotInfo {
            name: metadata.name,
            created_at: metadata.created_at,
            path: snapshot_dir.to_string_lossy().to_string(),
            labels: metadata.labels,
            keep: metadata.keep,
            ttl_secs: metadata.ttl_secs,
            total_bytes: None,
            unique_bytes: None,
            shared_bytes: None,
        })
    });
    if let Err(err) = snapshot_result {
        if mirror {
            let _ = crate::plugin::storage::delete_snapshot(state_dir, &workspace, &snapshot_name);
        }
        if snapshot_dir.exists() {
            fs::remove_dir_all(&snapshot_dir).with_context(|| {
                format!(
                    "failed to clean up partial snapshot directory {}",
                    snapshot_dir.display()
                )
            })?;
        }
        return Err(err);
    }
    snapshot_result
}
