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
    /// Prebuilt `cgroup.procs` path for the child's own pre-exec join:
    /// building it there would allocate between fork and exec.
    cgroup_procs: Option<std::ffi::CString>,
    /// Effective RLIMIT_NPROC for the no-cgroup path, computed at prepare
    /// time. `None` when a cgroup bounds the plugin (pids.max applies
    /// from exec because the child self-places pre-exec).
    nproc_limit: Option<u64>,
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
        let seccomp = permissions.seccomp.then(|| build_deny_filter(true, true));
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
        let cgroup_procs = cgroup
            .as_deref()
            .map(|dir| dir.join("cgroup.procs"))
            .map(|path| {
                std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                    .context("plugin cgroup path is not NUL-free")
            })
            .transpose()?;
        // RLIMIT_NPROC counts tasks for the whole uid, not per plugin, so
        // the raw permission value (max 256) refuses forks on any busy
        // shared host. With a cgroup, pids.max is exact and the rlimit is
        // redundant. Without one, translate the permission into the
        // kernel's terms: however many tasks the target uid already has,
        // plus the plugin's own budget.
        let nproc_limit = if cgroup.is_none() {
            let target_uid = run_as
                .map(|(uid, _)| uid)
                .unwrap_or_else(|| unsafe { libc::geteuid() });
            Some(current_uid_tasks(target_uid).saturating_add(permissions.max_processes))
        } else {
            None
        };
        Ok(Self {
            permissions,
            filesystem,
            seccomp,
            run_as,
            cgroup,
            cgroup_procs,
            nproc_limit,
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
        // Join the cgroup BEFORE exec, from inside the child: the parent
        // writing cgroup.procs after spawn races the child's own forks,
        // and anything forked in that window escapes pids.max/memory.max
        // permanently (only the leader gets migrated by the parent write).
        if let Some(procs) = &self.cgroup_procs {
            let fd = unsafe { libc::open(procs.as_ptr(), libc::O_WRONLY) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let pid = unsafe { libc::getpid() };
            let mut buf = [0u8; 16];
            let mut len = 0usize;
            let mut value = pid as u32;
            let mut digits = [0u8; 10];
            let mut ndigits = 0usize;
            loop {
                digits[ndigits] = b'0' + (value % 10) as u8;
                ndigits += 1;
                value /= 10;
                if value == 0 {
                    break;
                }
            }
            while ndigits > 0 {
                ndigits -= 1;
                buf[len] = digits[ndigits];
                len += 1;
            }
            let written = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, len) };
            let error = if written < 0 {
                Some(std::io::Error::last_os_error())
            } else {
                None
            };
            unsafe { libc::close(fd) };
            if let Some(error) = error {
                return Err(error);
            }
        }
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
        if let Some(limit) = self.nproc_limit {
            set_limit(libc::RLIMIT_NPROC, limit)?;
        }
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

/// Tasks currently owned by `uid`, counted from /proc. Prepare-time only
/// (file reads are forbidden in the pre-exec hook that consumes this).
fn current_uid_tasks(uid: u32) -> u64 {
    let mut count = 0u64;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.parse::<u32>().is_err() {
            continue;
        }
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if rest
                    .split_whitespace()
                    .next()
                    .is_some_and(|first| first.parse::<u32>().is_ok_and(|owner| owner == uid))
                {
                    count += 1;
                }
                break;
            }
        }
    }
    count
}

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
