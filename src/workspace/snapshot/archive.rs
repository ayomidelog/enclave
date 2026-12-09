use super::*;

use crate::hostcmd::HostCommand;

use std::time::Duration;

// A snapshot archive can be large, so its transfer gets a longer deadline than
// the default while still being bounded.
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(600);

pub fn export_workspace_snapshot_archive(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    snapshot_name: &str,
    output: &Path,
) -> Result<WorkspaceSnapshotArchiveInfo> {
    crate::operation::check_cancelled()?;
    validate_snapshot_name(snapshot_name)?;
    let snapshot_dir = with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))?;
        crate::plugin::storage::ensure_snapshot_local(state_dir, &workspace, snapshot_name)?;
        let snapshot_dir = snapshot_directory(&workspace, snapshot_name)?;
        ensure_snapshot_layout(&snapshot_dir, snapshot_name)?;
        Ok(snapshot_dir)
    })?;
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    export_snapshot_archive(&snapshot_dir, snapshot_name, output)?;
    Ok(WorkspaceSnapshotArchiveInfo {
        name: snapshot_name.to_string(),
        archive_path: output.to_string_lossy().to_string(),
    })
}

pub fn import_workspace_snapshot_archive(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    archive: &Path,
    snapshot_name: Option<&str>,
    replace: bool,
) -> Result<WorkspaceSnapshotInfo> {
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

    let workspace_dir = PathBuf::from(&workspace.workspace_path);
    let workspace_dir =
        crate::fsutil::ensure_path_within(&workspace_dir, &workspace_dir, "workspace path")?;
    let snapshots_dir = workspace_dir.join("snapshots");
    fs::create_dir_all(&snapshots_dir)
        .with_context(|| format!("failed to create {}", snapshots_dir.display()))?;

    let temp_dir = temporary_workspace("snapshot-import");
    fs::create_dir_all(&temp_dir)
        .with_context(|| format!("failed to create {}", temp_dir.display()))?;

    let outcome = (|| {
        extract_archive(archive, &temp_dir)?;
        let extracted_root = locate_extracted_snapshot(&temp_dir)?;
        let mut metadata = read_snapshot_metadata(&extracted_root)?;
        if metadata.format_version > super::SNAPSHOT_FORMAT_VERSION {
            bail!(
                "archive format version {} is newer than this daemon understands",
                metadata.format_version
            );
        }
        let actual = hash::digest_tree(&[
            ("fs", &extracted_root.join("fs")),
            ("home-upper", &extracted_root.join("home-upper")),
        ])
        .context("archive does not hold a snapshot tree")?;
        match &metadata.digest {
            Some(recorded) if recorded != &actual => {
                bail!("archive snapshot tree does not match its recorded digest")
            }
            Some(_) => {}
            None => metadata.digest = Some(actual),
        }
        let target_name = snapshot_name.unwrap_or(&metadata.name);
        validate_snapshot_name(target_name)?;

        let destination = snapshots_dir.join(target_name);
        if destination.exists() && !replace {
            bail!(
                "snapshot '{}' already exists for workspace '{}'; pass --replace to overwrite it",
                target_name,
                workspace.name
            );
        }
        // Claim the name atomically before the long staging copy (like
        // snapshot create's create_dir): without it, two concurrent
        // imports of the same name both pass the exists check and the
        // second silently replaces the first. The placeholder dir is
        // swapped out by the install rename below.
        let claimed = if replace {
            false
        } else {
            match fs::create_dir(&destination) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    bail!(
                        "snapshot '{}' already exists for workspace '{}'; pass --replace to overwrite it",
                        target_name,
                        workspace.name
                    );
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to claim {}", destination.display()));
                }
            }
        };
        let staging = snapshots_dir.join(format!(
            ".import-{}-{}",
            target_name,
            &uuid::Uuid::new_v4().to_string()[..8]
        ));
        let backup = snapshots_dir.join(format!(
            ".backup-{}-{}",
            target_name,
            &uuid::Uuid::new_v4().to_string()[..8]
        ));
        let install = (|| {
            copy_dir_recursive(&extracted_root, &staging, None)?;
            // Seal like a created snapshot: later snapshots hardlink
            // against this tree, and writable shared inodes would let a
            // later write corrupt both snapshots silently.
            super::paths::seal_snapshot_payloads(&staging)?;
            crate::operation::check_cancelled()?;
            let final_metadata = SnapshotMetadata {
                name: target_name.to_string(),
                created_at: metadata.created_at.clone(),
                digest: metadata.digest.clone(),
                format_version: metadata.format_version,
                labels: metadata.labels.clone(),
                keep: metadata.keep,
                ttl_secs: metadata.ttl_secs,
            };
            let metadata_path = staging.join("snapshot.json");
            crate::fsutil::write_file_atomic(
                &metadata_path,
                serde_json::to_string_pretty(&final_metadata)?.as_bytes(),
                0o600,
            )
            .with_context(|| format!("failed to write {}", metadata_path.display()))?;

            if destination.exists() {
                fs::rename(&destination, &backup)
                    .with_context(|| format!("failed to move {} aside", destination.display()))?;
            }
            if let Err(error) = fs::rename(&staging, &destination) {
                if backup.exists() {
                    let _ = fs::rename(&backup, &destination);
                }
                return Err(error).with_context(|| {
                    format!("failed to install snapshot {}", destination.display())
                });
            }
            if let Err(error) = crate::plugin::storage::put_snapshot(
                state_dir,
                &workspace,
                target_name,
                &destination,
            ) {
                let _ = fs::remove_dir_all(&destination);
                if backup.exists() {
                    let _ = fs::rename(&backup, &destination);
                }
                return Err(error);
            }
            let _ = fs::remove_dir_all(&backup);
            Ok::<WorkspaceSnapshotInfo, anyhow::Error>(WorkspaceSnapshotInfo {
                name: final_metadata.name,
                created_at: final_metadata.created_at,
                path: destination.to_string_lossy().to_string(),
                labels: final_metadata.labels,
                keep: final_metadata.keep,
                ttl_secs: final_metadata.ttl_secs,
                total_bytes: None,
                unique_bytes: None,
                shared_bytes: None,
            })
        })();
        let _ = fs::remove_dir_all(&staging);
        if install.is_err() && backup.exists() && !destination.exists() {
            let _ = fs::rename(&backup, &destination);
        }
        if claimed && install.is_err() && !destination.join("snapshot.json").exists() {
            // Our claim placeholder (or its restored backup form): remove
            // it so a retry is not blocked by an empty claimed directory.
            let _ = fs::remove_dir_all(&destination);
            let _ = fs::remove_dir_all(&backup);
        }
        install
    })();

    let _ = fs::remove_dir_all(&temp_dir);
    outcome
}

pub(crate) fn export_snapshot_archive(
    snapshot_dir: &Path,
    snapshot_name: &str,
    output: &Path,
) -> Result<()> {
    let parent = snapshot_dir.parent().ok_or_else(|| {
        anyhow!(
            "snapshot directory {} has no parent directory",
            snapshot_dir.display()
        )
    })?;
    let temporary = output.with_file_name(format!(
        ".{}.{}.tmp",
        output
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default(),
        &uuid::Uuid::new_v4().to_string()[..8]
    ));
    let mut command = HostCommand::new("tar").arg("-C").arg(parent);
    if output_uses_gzip(output) {
        command = command.arg("-czf");
    } else {
        command = command.arg("-cf");
    }
    let result = command
        .arg(&temporary)
        .arg(snapshot_name)
        .timeout(ARCHIVE_TIMEOUT)
        .run_checked_cancellable()
        .with_context(|| format!("failed to run tar for {}", snapshot_dir.display()));
    match result {
        Ok(_) => fs::rename(&temporary, output)
            .with_context(|| format!("failed to install snapshot archive {}", output.display())),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
    }
}

pub(crate) fn extract_archive(archive: &Path, target_dir: &Path) -> Result<()> {
    if !archive.is_file() {
        bail!(
            "archive {} does not exist or is not a regular file",
            archive.display()
        );
    }
    HostCommand::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(target_dir)
        .timeout(ARCHIVE_TIMEOUT)
        .run_checked()
        .with_context(|| format!("failed to run tar -xf {}", archive.display()))?;
    Ok(())
}

pub(crate) fn locate_extracted_snapshot(extract_dir: &Path) -> Result<PathBuf> {
    if looks_like_snapshot_dir(extract_dir) {
        return Ok(extract_dir.to_path_buf());
    }

    let mut candidates = Vec::new();
    for entry in fs::read_dir(extract_dir)
        .with_context(|| format!("failed to read {}", extract_dir.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() && looks_like_snapshot_dir(&entry.path()) {
            candidates.push(entry.path());
        }
    }

    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => bail!(
            "archive did not contain a recognizable snapshot layout under {}",
            extract_dir.display()
        ),
        _ => bail!(
            "archive contained multiple snapshot-like directories under {}; keep a single snapshot payload per archive",
            extract_dir.display()
        ),
    }
}

pub(crate) fn looks_like_snapshot_dir(path: &Path) -> bool {
    path.join("snapshot.json").is_file()
        && path.join("fs").is_dir()
        && path.join("home-upper").is_dir()
}

pub(crate) fn output_uses_gzip(path: &Path) -> bool {
    matches!(path.extension().and_then(OsStr::to_str), Some("gz" | "tgz"))
}
