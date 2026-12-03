//! The daemon socket and pid file lifecycle.
//!
//! The socket path is what a client connects to and what proves whether a daemon
//! is already running, so preparing it is the step that has to be careful: a live
//! socket means a live daemon, a stale socket is safe to replace, and anything
//! that is not a socket at all is refused rather than removed.

use std::fs;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Take the listening socket systemd passed us, when socket-activated.
///
/// systemd starts the daemon with `LISTEN_PID`/`LISTEN_FDS` set and the
/// sockets from fd 3 on. The unit carries exactly one stream, so fd 3 is it.
/// The descriptor is duplicated onto a close-on-exec fd so helpers the daemon
/// spawns never inherit the listener, and the variables are cleared so they
/// do not leak the claim into children.
pub(super) fn adopt_activation_listener() -> Result<Option<UnixListener>> {
    let claimed = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        == Some(std::process::id())
        && std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|fds| fds.parse::<u32>().ok())
            .is_some_and(|fds| fds >= 1);
    if !claimed {
        return Ok(None);
    }
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    let mut sock_type: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            3,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut sock_type as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        bail!("systemd activation claimed a socket, but fd 3 is not one");
    }
    let fd = unsafe { libc::dup(3) };
    if fd < 0 {
        bail!(
            "failed to adopt the systemd socket: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        unsafe { libc::close(fd) };
        bail!("failed to mark the adopted socket close-on-exec");
    }
    Ok(Some(unsafe { UnixListener::from_raw_fd(fd) }))
}

pub(super) fn prepare_runtime_paths(socket_path: &Path, pid_file: &Path) -> Result<()> {
    ensure_parent_dirs(socket_path, pid_file)?;
    if socket_path.exists() {
        let metadata = fs::symlink_metadata(socket_path)
            .with_context(|| format!("failed to stat {}", socket_path.display()))?;
        if metadata.file_type().is_symlink() {
            bail!(
                "refusing to use symlink socket path {}",
                socket_path.display()
            );
        }
        if !metadata.file_type().is_socket() {
            bail!(
                "refusing to use non-socket path {} for daemon socket",
                socket_path.display()
            );
        }

        match UnixStream::connect(socket_path) {
            Ok(_) => {
                bail!(
                    "socket path {} is active; stop the running daemon first",
                    socket_path.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(socket_path).with_context(|| {
                    format!("failed to remove stale socket {}", socket_path.display())
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                bail!(
                    "permission denied while probing existing socket {}: {}",
                    socket_path.display(),
                    err
                );
            }
            Err(err) => {
                bail!(
                    "failed to probe existing socket {}: {}",
                    socket_path.display(),
                    err
                );
            }
        }
    }
    Ok(())
}

pub(super) fn cleanup_files(socket_path: &Path, pid_file: &Path, keep_socket: bool) -> Result<()> {
    if !keep_socket && socket_path.exists() {
        fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove socket {}", socket_path.display()))?;
    }
    if pid_file.exists() {
        fs::remove_file(pid_file)
            .with_context(|| format!("failed to remove pid file {}", pid_file.display()))?;
    }
    Ok(())
}

pub(super) fn ensure_parent_dirs(socket_path: &Path, pid_file: &Path) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        crate::fsutil::ensure_secure_dir(parent)?;
    }
    if let Some(parent) = pid_file.parent() {
        crate::fsutil::ensure_secure_dir(parent)?;
    }
    Ok(())
}

pub(super) fn apply_group(socket_path: &Path, group: &str) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;

    let name = CString::new(group).map_err(|_| anyhow::anyhow!("socket group contains NUL"))?;
    let entry = unsafe { libc::getgrnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("socket group '{}' does not exist", group);
    }
    let gid = unsafe { (*entry).gr_gid };
    let path = CString::new(socket_path.as_os_str().as_encoded_bytes())
        .map_err(|_| anyhow::anyhow!("socket path contains NUL"))?;
    let result = unsafe { libc::chown(path.as_ptr(), u32::MAX, gid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to set group on {}", socket_path.display()));
    }
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("failed to set mode on {}", socket_path.display()))?;
    Ok(())
}
