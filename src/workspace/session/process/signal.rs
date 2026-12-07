//! Signalling a workspace runtime, and refusing to signal one this daemon
//! does not own.
//!
//! Every path that ends a runtime goes through here, so the check that the pid
//! still names the process the record describes lives in one place rather than
//! being repeated by each caller.

use super::*;

pub(in crate::workspace::session) fn send_signal(pid: u32, signal: i32) -> Result<()> {
    let rc = unsafe { libc::kill(pid as i32, signal) };
    if rc == 0 {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }

    Err(anyhow!(
        "failed to send signal {} to pid {}: {}",
        signal,
        pid,
        err
    ))
}

/// SIGKILL a session leader and every descendant currently under it.
///
/// This is only the fallback for hosts without `cgroup.kill` (cgroup v1 or
/// kernels predating it): there the session has no cgroup to kill, and
/// signalling the leader alone would orphan every child. The tree is
/// snapshotted and signalled promptly; a pid that exits and is recycled in
/// that millisecond window could in principle receive a stray SIGKILL, so
/// callers must prefer `cgroup.kill` whenever the kernel offers it. Never
/// signals pid 1 or this process itself.
pub(in crate::workspace::session) fn kill_process_tree(root: u32) -> Result<()> {
    tracing::warn!("cgroup.kill unavailable; killing the process tree of pid {root} directly");
    let me = std::process::id();
    let mut order = vec![root];
    let mut index = 0;
    while index < order.len() {
        let parent = order[index];
        index += 1;
        for child in child_pids(parent) {
            if child != 1 && child != me && !order.contains(&child) {
                order.push(child);
            }
        }
    }
    // Children first so nothing is reparented mid-walk onto an init that
    // outlives the stop; the leader last. Every pid is attempted even when
    // one fails: the caller re-checks survivors afterwards, so a single
    // EPERM must not spare the rest of the tree.
    let mut first_error = None;
    for pid in order.iter().rev() {
        if let Err(error) = send_signal(*pid, libc::SIGKILL) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Live pids whose parent is `parent`, via one `/proc` scan.
fn child_pids(parent: u32) -> Vec<u32> {
    let mut children = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return children;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == parent {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // comm may contain spaces and parens; the ppid is the field after it.
        let Some(rest) = stat.rsplit_once(')').map(|(_, tail)| tail) else {
            continue;
        };
        let ppid = rest
            .split_whitespace()
            .nth(1)
            .and_then(|f| f.parse::<u32>().ok());
        if ppid == Some(parent) {
            children.push(pid);
        }
    }
    children
}

/// Whether a recorded pid is one this process may signal.
///
/// A pid that is alive but is not something this process may end means the record
/// that named it is stale, which is a different outcome from the check itself
/// failing. Callers decide what to do with that, so the distinction is a type
/// rather than a substring of the message. One of the outcomes is a moment rather
/// than a verdict, because a runtime that was just spawned does not look like one
/// yet, and only the caller knows whether waiting is worth it.
pub(in crate::workspace::session) enum SignalTarget {
    /// The pid is an Enclave runtime this process owns.
    Signallable,
    /// The pid is alive and matches the record, but its command line does not
    /// name a runtime.
    ///
    /// A process carries its launcher's command line from the `fork` that created
    /// it until the `exec` that makes it the runtime has finished, and while that
    /// `exec` is in progress `/proc/<pid>/cmdline` reads as empty or as a
    /// half-copied argument vector. A runtime is therefore in this state for a
    /// moment after it is spawned, and a process that is not a runtime is in it for
    /// as long as it lives. Waiting is the only thing that tells the two apart, so
    /// the wait belongs to the caller: this outcome reports what the pid looks like
    /// now, and the caller decides how long to wait before it calls the record
    /// stale.
    Starting,
    /// The pid belongs to another user, so it cannot be a runtime this process
    /// started and the record that named it is stale.
    ForeignOwner { owner_uid: u32 },
}

impl SignalTarget {
    pub(in crate::workspace::session) fn is_signallable(&self) -> bool {
        matches!(self, Self::Signallable)
    }
}

pub(in crate::workspace::session) fn verify_signal_target(
    pid: u32,
    expected_starttime_ticks: Option<u64>,
) -> Result<SignalTarget> {
    if !process_matches(pid, expected_starttime_ticks) {
        return Ok(SignalTarget::Signallable);
    }

    let status_path = format!("/proc/{pid}/status");
    let status = match fs::read_to_string(&status_path) {
        Ok(status) => status,
        // A process can exit between the liveness check above and this read. That is
        // not a failure to inspect it, it is the answer: a pid that is gone is one there
        // is nothing left to refuse. Reporting it as an error would fail the whole stop,
        // and a stop that fails leaves the record and the runtime in place, which is the
        // opposite of what this check is for.
        Err(_) if !process_matches(pid, expected_starttime_ticks) => {
            return Ok(SignalTarget::Signallable);
        }
        Err(error) => return Err(error).with_context(|| format!("failed to read {}", status_path)),
    };
    let uid_line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or_else(|| anyhow!("missing Uid line in {}", status_path))?;
    let owner_uid = uid_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("failed to parse uid from {}", status_path))?
        .parse::<u32>()
        .with_context(|| format!("failed to parse uid in {}", status_path))?;
    let current_uid = current_euid();
    if current_uid != 0 && owner_uid != current_uid {
        return Ok(SignalTarget::ForeignOwner { owner_uid });
    }

    let cmdline_path = format!("/proc/{pid}/cmdline");
    let cmdline = match fs::read(&cmdline_path) {
        Ok(cmdline) => cmdline,
        // The same race as the status read above, and the same answer.
        Err(_) if !process_matches(pid, expected_starttime_ticks) => {
            return Ok(SignalTarget::Signallable);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", cmdline_path))
        }
    };
    let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    if !looks_like_enclave_runtime_cmdline(&cmdline) {
        return Ok(SignalTarget::Starting);
    }

    Ok(SignalTarget::Signallable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn exited(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) != 0 }
    }

    #[test]
    fn kill_process_tree_reaps_children_alongside_leader() {
        let mut leader = std::process::Command::new("sh")
            .arg("-c")
            .arg("sleep 120 & wait")
            .spawn()
            .expect("spawn shell");
        let root = leader.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let children = loop {
            let children = child_pids(root);
            if !children.is_empty() || Instant::now() > deadline {
                break children;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(!children.is_empty(), "expected the shell to fork a child");

        kill_process_tree(root).expect("tree kill");
        let _ = leader.wait();

        let deadline = Instant::now() + Duration::from_secs(5);
        while (!exited(root) || children.iter().any(|pid| !exited(*pid)))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(exited(root), "leader {root} still alive after tree kill");
        for pid in &children {
            assert!(exited(*pid), "child {pid} still alive after tree kill");
        }
    }
}
