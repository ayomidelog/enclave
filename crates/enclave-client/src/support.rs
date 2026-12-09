use super::*;

/// The operation id from the most recent envelope on this thread, if any.
///
/// Mutating CLI commands print it so the operator can tie the command they
/// typed to the journal record and log lines for the work it caused.
pub fn last_operation_id() -> Option<String> {
    LAST_OPERATION_ID.with(|id| id.borrow().clone())
}

pub(crate) fn note_operation_id(operation_id: &str) {
    if operation_id.is_empty() {
        return;
    }
    LAST_OPERATION_ID.with(|id| *id.borrow_mut() = Some(operation_id.to_string()));
}

/// Whether the error means no daemon is listening, for autostart decisions.
pub fn is_daemon_unreachable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ClientError>()
            .is_some_and(ClientError::is_unreachable)
    })
}

/// Reject a socket path that is a symlink, not a socket, or accessible to
/// callers who should not reach the daemon.
pub(crate) fn verify_socket(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat socket {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("socket path {} must not be a symlink", path.display());
    }
    if !metadata.file_type().is_socket() {
        bail!("path {} is not a unix socket", path.display());
    }
    let euid = unsafe { libc::geteuid() };
    let mode = metadata.permissions().mode() & 0o777;
    if metadata.uid() != euid && !(mode & 0o020 != 0 && caller_in_group(metadata.gid())) {
        bail!(
            "socket {} is owned by uid {}, expected {} or membership in its group",
            path.display(),
            metadata.uid(),
            euid
        );
    }
    if mode & 0o002 != 0 {
        bail!(
            "socket {} is world writable (mode {:o}); expected owner or group access",
            path.display(),
            mode
        );
    }
    if mode & 0o020 != 0 && !caller_in_group(metadata.gid()) {
        bail!(
            "socket {} is group writable (mode {:o}) for a group the caller is not in",
            path.display(),
            mode
        );
    }
    Ok(())
}

fn caller_in_group(gid: u32) -> bool {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 || unsafe { libc::getegid() } == gid {
        return true;
    }
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return false;
    }
    let mut groups = vec![0 as libc::gid_t; count as usize];
    let read = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    read > 0 && groups[..read as usize].contains(&gid)
}
