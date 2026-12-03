use std::path::Path;

use anyhow::{Context, Result};

use super::landlock::FilesystemSandbox;
use super::manifest::{PluginMode, PluginPermissions};

pub(crate) struct PluginSandbox {
    permissions: PluginPermissions,
    filesystem: FilesystemSandbox,
}

impl PluginSandbox {
    pub(crate) fn prepare(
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
        Ok(Self {
            permissions,
            filesystem,
        })
    }

    pub(crate) fn apply(&self) -> std::io::Result<()> {
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if !self.permissions.network && unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error());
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
