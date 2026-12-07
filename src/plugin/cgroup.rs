//! One cgroup per plugin for hard limits and fair CPU shares.
//!
//! rlimits constrain what a single process may allocate, but a plugin that
//! forks helpers spreads across them: each child gets a fresh address space
//! and the NPROC count is per-UID, not per-plugin. The cgroup bounds the whole
//! tree instead (`memory.max`, `pids.max`), and `cpu_shares` becomes the
//! cgroup's `cpu.weight`, so a busy plugin takes a configured share of
//! contended cores rather than starving its siblings.
//!
//! Placement is best-effort: an unprivileged daemon, a cgroup v1 host, or a
//! read-only `/sys/fs/cgroup` runs the plugin without a cgroup and the rlimits
//! still apply. A prepared cgroup whose placement fails afterwards is an
//! error, because the plugin would run unlimited after being promised limits.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const PLUGIN_PARENT: &str = "enclave-plugins";

fn cgroup_root() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}

/// Prepare (or reuse) the cgroup for a plugin and apply its limits.
///
/// Returns `Ok(None)` when the host cannot hold plugin cgroups, so the caller
/// runs the plugin on rlimits alone.
pub(crate) fn ensure_plugin_cgroup(
    name: &str,
    memory_mb: u64,
    pids_max: u64,
    cpu_shares: u64,
) -> Result<Option<PathBuf>> {
    if !cgroup_root().join("cgroup.controllers").exists() {
        tracing::debug!("plugin cgroups need cgroup v2; running {name} on rlimits alone");
        return Ok(None);
    }
    if !is_safe_name(name) {
        anyhow::bail!("plugin name {name:?} is unsafe for a cgroup");
    }
    let parent = cgroup_root().join(PLUGIN_PARENT);
    if let Err(error) = std::fs::create_dir_all(&parent) {
        tracing::debug!("cannot create plugin cgroup parent: {error:#}");
        return Ok(None);
    }
    // Weights and limits only take effect when the parents enable the
    // controllers; failures here mean the writes below fail too, which the
    // caller reads as unavailable.
    let _ = std::fs::write(
        cgroup_root().join("cgroup.subtree_control"),
        "+cpu +memory +pids",
    );
    let _ = std::fs::write(parent.join("cgroup.subtree_control"), "+cpu +memory +pids");
    let path = parent.join(format!("enclave-plugin-{name}"));
    if let Err(error) = std::fs::create_dir_all(&path) {
        tracing::debug!("cannot create plugin cgroup for {name}: {error:#}");
        return Ok(None);
    }
    let write = |file: &str, value: &str| {
        std::fs::write(path.join(file), value)
            .with_context(|| format!("failed to write {file} for plugin {name}"))
    };
    if let Err(error) = (|| -> Result<()> {
        write("memory.max", &(memory_mb * 1024 * 1024).to_string())?;
        write("pids.max", &pids_max.to_string())?;
        write("cpu.weight", &cpu_shares.clamp(1, 10000).to_string())?;
        Ok(())
    })() {
        tracing::debug!("cannot tune plugin cgroup for {name}: {error:#}");
        return Ok(None);
    }
    Ok(Some(path))
}

/// Move a freshly spawned plugin into its cgroup.
pub(crate) fn place_in_cgroup(cgroup: &Path, pid: u32) -> Result<()> {
    std::fs::write(cgroup.join("cgroup.procs"), pid.to_string())
        .with_context(|| format!("failed to place plugin pid {pid} in {}", cgroup.display()))
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_plugin_names_are_refused() {
        assert!(is_safe_name("vault-github"));
        assert!(is_safe_name("auth.v2_final"));
        assert!(!is_safe_name(""));
        assert!(!is_safe_name("../escape"));
        assert!(!is_safe_name("a/b"));
        assert!(!is_safe_name("a b"));
    }
}
