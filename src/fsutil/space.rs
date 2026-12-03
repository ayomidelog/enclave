use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{anyhow, Context, Result};

pub(crate) fn free_bytes(path: &Path) -> Result<u64> {
    Ok(filesystem_usage(path)?.free_bytes)
}

pub(crate) struct FilesystemUsage {
    pub(crate) used_bytes: u64,
    pub(crate) free_bytes: u64,
    pub(crate) inodes_used: u64,
}

pub(crate) fn filesystem_usage(path: &Path) -> Result<FilesystemUsage> {
    let display = path.display().to_string();
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains a NUL byte: {display}"))?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to read free space for {display}"));
    }
    let stats = unsafe { stats.assume_init() };
    Ok(FilesystemUsage {
        used_bytes: stats
            .f_blocks
            .saturating_sub(stats.f_bfree)
            .saturating_mul(stats.f_frsize),
        free_bytes: stats.f_bavail.saturating_mul(stats.f_frsize),
        inodes_used: stats.f_files.saturating_sub(stats.f_ffree),
    })
}
