//! Keeping the daemon responsive while its workloads burn CPU and memory.
//!
//! Workspaces run with CPU and memory quotas, but quotas only cap each
//! workspace: three workspaces entitled to 160% of one CPU each still
//! oversubscribe a two-core host. Without its own cgroup the daemon's threads
//! compete on equal terms with every workload process, so heavy workspaces starve
//! the control plane itself: requests stall, and on a memory-pressured host the
//! daemon's pages get reclaimed and every request page-faults back in.
//!
//! At startup the daemon therefore moves itself into a dedicated cgroup with a
//! maximum CPU weight and a memory floor. The weight only matters against
//! siblings, so it cannot starve workloads that still have quota headroom; it
//! just guarantees the daemon is scheduled first when cores are contended. The
//! memory floor keeps the daemon's own pages out of reclaim. All of this is
//! best-effort: an unprivileged daemon, a read-only `/sys/fs/cgroup`, or an
//! explicit `ENCLAVE_DAEMON_CGROUP=off` leaves the daemon where it started.

use std::path::Path;

use super::layout::{is_cgroup_v2_available, CGROUP_ROOT};

const DAEMON_CGROUP_NAME: &str = "enclave-daemon";
/// Maximum weight: the daemon wins scheduling against any default-weight sibling.
const DAEMON_CPU_WEIGHT: &str = "10000";
/// Memory the kernel must not reclaim from the daemon under pressure.
const DAEMON_MEMORY_LOW_BYTES: u64 = 256 * 1024 * 1024;
/// cgroup v1 CPU share equivalent of the maximum weight.
const DAEMON_CPU_SHARES_V1: &str = "10240";

/// Move this process into the protected daemon cgroup.
///
/// Never fails startup: every step logs and continues, because a daemon that
/// cannot protect itself must still serve.
pub fn protect_daemon() {
    if std::env::var("ENCLAVE_DAEMON_CGROUP")
        .map(|value| value.eq_ignore_ascii_case("off") || value == "0")
        .unwrap_or(false)
    {
        tracing::debug!("daemon cgroup protection disabled by ENCLAVE_DAEMON_CGROUP");
        return;
    }
    protect_daemon_at(Path::new(CGROUP_ROOT), is_cgroup_v2_available());
}

/// Apply protection under an explicit root, so tests can use a temp dir.
#[cfg(test)]
pub(super) fn protect_daemon_for_test(root: &Path, v2: bool) {
    protect_daemon_at(root, v2);
}

fn protect_daemon_at(root: &Path, v2: bool) {
    if v2 {
        protect_daemon_v2(root);
    } else {
        protect_daemon_v1(root);
    }
}

fn protect_daemon_v2(root: &Path) {
    let path = root.join(DAEMON_CGROUP_NAME);
    if let Err(error) = std::fs::create_dir_all(&path) {
        tracing::debug!(
            "daemon cgroup protection unavailable (cannot create {}): {error:#}",
            path.display()
        );
        return;
    }
    // The weight and floor only take effect when the parent enables the
    // controllers. systemd normally already has; enabling again is a no-op,
    // and failing here just means the tunables below will fail too.
    let _ = super::write_cgroup_value(&root.join("cgroup.subtree_control"), "+cpu +memory");
    if let Err(error) = super::write_cgroup_value(&path.join("cpu.weight"), DAEMON_CPU_WEIGHT) {
        tracing::debug!("cannot set daemon cpu.weight: {error:#}");
    }
    if let Err(error) = super::write_cgroup_value(
        &path.join("memory.low"),
        &DAEMON_MEMORY_LOW_BYTES.to_string(),
    ) {
        tracing::debug!("cannot set daemon memory.low: {error:#}");
    }
    move_self_into(&path);
}

/// cgroup v1 fallback: per-controller hierarchies with their own dialects.
fn protect_daemon_v1(root: &Path) {
    let cpu = root.join("cpu").join(DAEMON_CGROUP_NAME);
    if std::fs::create_dir_all(&cpu).is_ok() {
        let _ = super::write_cgroup_value(&cpu.join("cpu.shares"), DAEMON_CPU_SHARES_V1);
        move_self_into(&cpu);
    }
    let memory = root.join("memory").join(DAEMON_CGROUP_NAME);
    if std::fs::create_dir_all(&memory).is_ok() {
        let _ = super::write_cgroup_value(
            &memory.join("memory.soft_limit_in_bytes"),
            &DAEMON_MEMORY_LOW_BYTES.to_string(),
        );
        move_self_into(&memory);
    }
    tracing::debug!("daemon cgroup protection applied for cgroup v1");
}

/// Write this process into a cgroup's `cgroup.procs`, moving every thread.
///
/// Already being there is the common restart case and succeeds silently.
fn move_self_into(path: &Path) {
    let pid = std::process::id().to_string();
    match super::write_cgroup_value(&path.join("cgroup.procs"), &pid) {
        Ok(()) => tracing::info!(
            "daemon moved itself into {} for workload isolation",
            path.display()
        ),
        Err(error) => tracing::debug!("cannot move the daemon into {}: {error:#}", path.display()),
    }
}
