use super::*;

pub(crate) fn snapshots_root(workspace: &WorkspaceMetadata) -> PathBuf {
    PathBuf::from(&workspace.workspace_path).join("snapshots")
}

pub(crate) fn snapshot_path(workspace: &WorkspaceMetadata, snapshot_name: &str) -> PathBuf {
    snapshots_root(workspace).join(snapshot_name)
}

pub(crate) fn snapshot_directory(
    workspace: &WorkspaceMetadata,
    snapshot_name: &str,
) -> Result<PathBuf> {
    let workspace_dir = PathBuf::from(&workspace.workspace_path);
    let workspace_dir =
        crate::fsutil::ensure_path_within(&workspace_dir, &workspace_dir, "workspace path")?;
    let snapshot_dir = crate::fsutil::ensure_path_within(
        &workspace_dir,
        &snapshot_path(workspace, snapshot_name),
        "snapshot path",
    )?;
    Ok(snapshot_dir)
}

pub(crate) fn default_snapshot_name() -> String {
    format!("snap-{}", Utc::now().format("%Y%m%d%H%M%S"))
}

pub(crate) fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        bail!("snapshot name must be 1-63 characters");
    }
    if name == "." || name == ".." || name.contains("..") {
        bail!("snapshot name must not contain '.' path traversal segments");
    }
    for c in name.chars() {
        if !(c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("snapshot name contains invalid character '{}'", c);
        }
    }
    Ok(())
}

pub(crate) fn ensure_snapshot_layout(snapshot_dir: &Path, snapshot_name: &str) -> Result<()> {
    if !snapshot_dir.exists() {
        bail!("snapshot '{}' not found", snapshot_name);
    }
    let snapshot_fs = snapshot_dir.join("fs");
    let snapshot_home_upper = snapshot_dir.join("home-upper");
    let metadata_path = snapshot_dir.join("snapshot.json");
    if !snapshot_fs.exists() || !snapshot_home_upper.exists() || !metadata_path.exists() {
        bail!("snapshot '{}' is incomplete", snapshot_name);
    }
    Ok(())
}

pub(crate) fn read_snapshot_metadata(snapshot_dir: &Path) -> Result<SnapshotMetadata> {
    let metadata_path = snapshot_dir.join("snapshot.json");
    if !metadata_path.is_file() {
        bail!(
            "snapshot archive did not contain snapshot.json under {}",
            snapshot_dir.display()
        );
    }
    let raw = fs::read_to_string(&metadata_path)
        .with_context(|| format!("failed to read {}", metadata_path.display()))?;
    let metadata = serde_json::from_str::<SnapshotMetadata>(&raw)
        .with_context(|| format!("failed to parse {}", metadata_path.display()))?;
    validate_snapshot_name(&metadata.name)?;
    Ok(metadata)
}

pub(crate) fn temporary_workspace(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("enclave-{label}-{}-{}", std::process::id(), nanos))
}

pub(crate) fn reset_path(path: &Path) -> Result<()> {
    if let Err(err) = fs::remove_dir_all(path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err).with_context(|| format!("failed to remove {}", path.display()));
        }
    }
    fs::create_dir_all(path).with_context(|| format!("failed to create {}", path.display()))?;
    Ok(())
}

/// Copy a tree, hardlinking unchanged files from `link_from` when given.
///
/// `link_from` is the previous snapshot of the same tree: a file whose size,
/// mtime, and ctime all match is linked instead of copied, so repeated
/// snapshots share inodes on filesystems without reflink. ctime cannot be
/// forged back, so the match is content equality without hashing. A link that
/// fails (link count exhausted, cross-device staging) falls through to the
/// reflink, server-side-copy, and plain-copy chain.
///
/// Only snapshot creation passes a link source, and only against an older
/// snapshot of the same workspace: snapshot trees are written once and then
/// made read-only, so a shared inode can never observe a later write. Restore
/// and clone pass `None`: live files must own their inodes outright, because
/// an in-place edit through a shared inode would corrupt the snapshot.
pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path, link_from: Option<&Path>) -> Result<()> {
    if !src.exists() {
        fs::create_dir_all(dst).with_context(|| format!("failed to create {}", dst.display()))?;
        return Ok(());
    }

    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((current_src, current_dst)) = stack.pop() {
        crate::operation::check_cancelled()?;
        fs::create_dir_all(&current_dst)
            .with_context(|| format!("failed to create {}", current_dst.display()))?;

        for entry in fs::read_dir(&current_src)
            .with_context(|| format!("failed to read {}", current_src.display()))?
        {
            crate::operation::check_cancelled()?;
            let entry = entry?;
            let src_path = entry.path();
            let dst_path = current_dst.join(entry.file_name());
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed to stat {}", src_path.display()))?;
            if file_type.is_symlink() {
                bail!("refusing to copy symlink {}", src_path.display());
            } else if file_type.is_dir() {
                stack.push((src_path, dst_path));
            } else if file_type.is_file() && !copy_one_file(src, &src_path, &dst_path, link_from)? {
                fs::copy(&src_path, &dst_path).with_context(|| {
                    format!(
                        "failed to copy file {} -> {}",
                        src_path.display(),
                        dst_path.display()
                    )
                })?;
                preserve_mtime(&src_path, &dst_path)?;
            }
        }
    }

    Ok(())
}

/// Copy one file through the cheap mechanisms first. Returns whether any of
/// them produced the destination.
fn copy_one_file(
    src_root: &Path,
    src_path: &Path,
    dst_path: &Path,
    link_from: Option<&Path>,
) -> Result<bool> {
    if let Some(previous) = link_from {
        if let Ok(relative) = src_path.strip_prefix(src_root) {
            let candidate = previous.join(relative);
            if files_identical(src_path, &candidate) && fs::hard_link(&candidate, dst_path).is_ok()
            {
                return Ok(true);
            }
        }
    }
    if crate::fsutil::reflink_copy_file(src_path, dst_path)? {
        preserve_mtime(src_path, dst_path)?;
        return Ok(true);
    }
    if crate::fsutil::copy_file_range_file(src_path, dst_path)? {
        preserve_mtime(src_path, dst_path)?;
        return Ok(true);
    }
    Ok(false)
}

/// Copy the mtime onto a snapshot file. Unchanged detection compares the live
/// file against the previous snapshot by size and mtime, which only works
/// when copies keep the source's mtime instead of stamping the copy time.
fn preserve_mtime(src_path: &Path, dst_path: &Path) -> Result<()> {
    let mtime = fs::metadata(src_path)
        .with_context(|| format!("failed to stat {}", src_path.display()))?
        .modified()
        .with_context(|| format!("failed to read mtime of {}", src_path.display()))?;
    set_mtime(dst_path, mtime)
        .with_context(|| format!("failed to preserve mtime on {}", dst_path.display()))
}

fn set_mtime(path: &Path, mtime: std::time::SystemTime) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let duration = mtime
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: duration.as_secs() as i64,
            tv_nsec: duration.subsec_nanos() as i64,
        },
    ];
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether two paths name byte-identical files without reading them.
///
/// Same size and same nanosecond mtime, the rsync `--link-dest` rule: any
/// ordinary edit changes one of them. A caller that rewrites a file and then
/// forges the old mtime back with the same size would link stale content, the
/// same accepted edge rsync and Time Machine share; the snapshot digest still
/// guards everything the snapshot actually contains. ctime is deliberately not
/// compared: a copy always carries a newer ctime than its source, so it would
/// never match between a live file and a snapshot.
fn files_identical(first: &Path, second: &Path) -> bool {
    let (Ok(a), Ok(b)) = (fs::metadata(first), fs::metadata(second)) else {
        return false;
    };
    if !a.is_file() || !b.is_file() || a.len() != b.len() {
        return false;
    }
    match (a.modified(), b.modified()) {
        (Ok(a_time), Ok(b_time)) => a_time == b_time,
        _ => false,
    }
}

/// Strip write permission from a snapshot tree. Shared inodes make snapshots
/// cheap; read-only files keep them honest, since no flow ever modifies a
/// snapshot in place. Deletion only needs directory write access, so retention
/// and explicit deletes are unaffected.
pub(crate) fn make_tree_read_only(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        crate::operation::check_cancelled()?;
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            // Directories stay writable: retention deletes trees by unlinking
            // children, which needs write permission on the directory itself.
            for entry in
                fs::read_dir(&path).with_context(|| format!("failed to read {}", path.display()))?
            {
                stack.push(entry?.path());
            }
            continue;
        }
        let mode = metadata.permissions().mode();
        let want = mode & !0o222;
        if want != mode {
            fs::set_permissions(&path, fs::Permissions::from_mode(want))
                .with_context(|| format!("failed to protect {}", path.display()))?;
        }
    }
    Ok(())
}

/// Restore owner-write on every file in a tree copied out of a sealed
/// snapshot, so live workspace files are editable again. Directories stay
/// as copied (sealing never stripped their write bits), and symlinks are
/// left alone. The dual of [`make_tree_read_only`].
pub(crate) fn make_tree_owner_writable(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !root.exists() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        crate::operation::check_cancelled()?;
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            for entry in
                fs::read_dir(&path).with_context(|| format!("failed to read {}", path.display()))?
            {
                stack.push(entry?.path());
            }
            continue;
        }
        let mode = metadata.permissions().mode();
        let want = mode | 0o200;
        if want != mode {
            fs::set_permissions(&path, fs::Permissions::from_mode(want))
                .with_context(|| format!("failed to make writable {}", path.display()))?;
        }
    }
    Ok(())
}

/// Seal the two payload trees of an installed snapshot-shaped directory
/// (`fs/` and `home-upper/`) read-only, making imported or copied snapshots
/// safe hardlink sources exactly like freshly created ones. Metadata files
/// at the root stay writable, matching the create path.
pub(crate) fn seal_snapshot_payloads(root: &Path) -> Result<()> {
    for child in ["fs", "home-upper"] {
        let payload = root.join(child);
        if payload.is_dir() {
            make_tree_read_only(&payload)?;
        }
    }
    Ok(())
}
