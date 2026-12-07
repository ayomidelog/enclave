use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::cgroup;
use super::landlock::FilesystemSandbox;
use super::manifest::{PluginMode, PluginPermissions};
use crate::workspace::session::{
    build_deny_filter, clear_capabilities_through, install_raw_filter,
};

/// The highest capability cleared in the child. Reading the kernel's ceiling
/// allocates, which a `pre_exec` hook must not do; 40 covers every capability
/// Enclave supports, and `no_new_privs` keeps the rest unreachable anyway.
const PREEXEC_CAP_LAST: u32 = 40;

pub(crate) struct PluginSandbox {
    permissions: PluginPermissions,
    filesystem: FilesystemSandbox,
    seccomp: Option<Vec<libc::sock_filter>>,
    run_as: Option<(u32, u32)>,
    cgroup: Option<PathBuf>,
}

impl PluginSandbox {
    pub(crate) fn prepare(
        plugin_name: &str,
        plugin_root: &Path,
        data_dir: &Path,
        permissions: &PluginPermissions,
        mode: PluginMode,
    ) -> Result<Self> {
        let filesystem = FilesystemSandbox::prepare(plugin_root, data_dir, permissions)
            .context("failed to prepare plugin filesystem sandbox")?;
        let mut permissions = permissions.clone();
        if mode == PluginMode::LongLived {
            permissions.max_cpu_seconds = 0;
        }
        let seccomp = permissions.seccomp.then(|| build_deny_filter(true));
        let run_as = match (permissions.run_as_uid, permissions.run_as_gid) {
            (Some(uid), gid) => Some((uid, gid.unwrap_or(uid))),
            (None, None) => None,
            (None, Some(_)) => anyhow::bail!("plugin run_as_gid needs run_as_uid"),
        };
        if let Some((uid, gid)) = run_as {
            // The plugin must own its data and read its artifact. Only the top
            // data directory is chowned: changing the UID of an existing data
            // tree is an operator action (wipe and reinstall), not a spawn cost.
            std::os::unix::fs::chown(data_dir, Some(uid), Some(gid)).with_context(|| {
                format!(
                    "failed to chown plugin data directory {}",
                    data_dir.display()
                )
            })?;
            make_readable(plugin_root).with_context(|| {
                format!(
                    "failed to make plugin artifact {} readable",
                    plugin_root.display()
                )
            })?;
        }
        let cgroup = cgroup::ensure_plugin_cgroup(
            plugin_name,
            permissions.max_memory_mb,
            permissions.max_processes,
            permissions.cpu_shares,
        )?;
        Ok(Self {
            permissions,
            filesystem,
            seccomp,
            run_as,
            cgroup,
        })
    }

    /// The prepared cgroup, when the host holds plugin cgroups. Captured before
    /// the spawn because `apply` moves the sandbox into the `pre_exec` hook.
    pub(crate) fn cgroup(&self) -> Option<&Path> {
        self.cgroup.as_deref()
    }

    /// Apply the sandbox in the child before `exec`. Raw syscalls only: no
    /// allocation, no file reads, nothing a `pre_exec` hook forbids.
    ///
    /// Order is load-bearing. The network namespace and the UID change need
    /// privilege, so they run first; capabilities are dropped only when the
    /// child is still root (a `setuid` child holds none and may not drop from
    /// the set); `no_new_privs` precedes the seccomp filter, which precedes
    /// the rlimits and the Landlock ruleset.
    pub(crate) fn apply(&mut self) -> std::io::Result<()> {
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if !self.permissions.network && unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if let Some((uid, gid)) = self.run_as {
            if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::setgid(gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::setuid(uid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        } else if unsafe { libc::geteuid() } == 0 {
            // A non-root child holds no capabilities and may not drop from
            // the set; only a root child has anything to clear.
            clear_capabilities_through(PREEXEC_CAP_LAST)?;
        }
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if let Some(filter) = self.seccomp.as_mut() {
            install_raw_filter(filter)?;
        }
        set_limit(
            libc::RLIMIT_AS,
            self.permissions.max_memory_mb * 1024 * 1024,
        )?;
        if self.permissions.max_cpu_seconds > 0 {
            set_limit(libc::RLIMIT_CPU, self.permissions.max_cpu_seconds)?;
        }
        set_limit(libc::RLIMIT_NPROC, self.permissions.max_processes)?;
        set_limit(libc::RLIMIT_NOFILE, self.permissions.max_open_files)?;
        self.filesystem.apply()
    }
}

/// Add other-read (and other-execute on directories) through an artifact tree
/// so a `run_as` plugin can read and execute it. Symlinks are never followed.
fn make_readable(root: &Path) -> std::io::Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let mode = metadata.permissions().mode();
        let want = if metadata.is_dir() {
            mode | 0o005
        } else {
            mode | 0o004
        };
        if want != mode {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(want))?;
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        }
    }
    Ok(())
}

#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(target_env = "musl")]
type RlimitResource = libc::c_int;

fn set_limit(resource: RlimitResource, value: u64) -> std::io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
