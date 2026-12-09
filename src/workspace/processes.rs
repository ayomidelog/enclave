//! Reading the process tree a workspace owns.
//!
//! `/proc/<runtime>/task` and the cgroup's `pids.current` answer different
//! questions. The first is processes in the workspace PID namespace; the second
//! counts tasks, including every thread. A workspace with a handful of services
//! can therefore report a task count near one hundred while its process count is
//! a small single digit. Both numbers are useful, but only when they are named
//! separately.

use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result};

use crate::workspace::session;

/// One process visible from the host inside a workspace PID namespace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct WorkspaceProcess {
    pub pid: u32,
    pub ppid: u32,
    #[serde(default)]
    pub process_group: u32,
    pub command: String,
    #[serde(default)]
    pub state: String,
    pub age_secs: Option<u64>,
    #[serde(default)]
    pub age_ms: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub threads: Option<u64>,
    pub detached: bool,
    pub job_id: Option<String>,
    #[serde(default)]
    pub exec_operation_id: Option<String>,
}

/// The host PIDs in one workspace PID namespace.
pub fn pids_in_namespace(runtime_pid: u32) -> Result<Vec<u32>> {
    let target = fs::read_link(format!("/proc/{runtime_pid}/ns/pid"))
        .with_context(|| format!("failed to read /proc/{runtime_pid}/ns/pid"))?;
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc").context("failed to read /proc")? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if fs::read_link(entry.path().join("ns/pid")).is_ok_and(|ns| ns == target) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    Ok(pids)
}

/// Host processes in the namespace whose process group belongs to a tracked job.
///
/// A process that starts a daemon of its own may change its process group. The
/// pid namespace is still the workspace's, but the job attribution is not: only
/// the group the helper created is evidence that a process belongs to that job.
pub fn job_process_count(runtime_pid: u32, job_pids: &BTreeMap<u32, String>) -> Result<usize> {
    let pids = pids_in_namespace(runtime_pid)?;
    let mut count = 0usize;
    for pid in pids {
        let Ok(identity) = read_process_identity(pid) else {
            continue;
        };
        if job_pids.contains_key(&identity.process_group) {
            count += 1;
        }
    }
    Ok(count)
}

/// Read the process table for one workspace.
///
/// `job_pids` maps a host process-group leader to the job that launched it, so a
/// detached job is named rather than guessed from its command line. Membership in
/// the group, not merely being a non-leader process, is what makes a process
/// detached.
pub fn list_workspace_processes(
    runtime_pid: u32,
    job_pids: &BTreeMap<u32, String>,
    exec_operations: &BTreeMap<u32, String>,
) -> Result<Vec<WorkspaceProcess>> {
    let pids = pids_in_namespace(runtime_pid)?;
    let mut processes = Vec::with_capacity(pids.len());
    for pid in pids {
        let Ok(identity) = read_process_identity(pid) else {
            continue;
        };
        let command = read_command(pid).unwrap_or_else(|| "<unknown>".to_string());
        let rss_bytes = read_rss_bytes(pid);
        let job_id = job_pids.get(&identity.process_group).cloned();
        let exec_operation_id = exec_operations.get(&identity.process_group).cloned();
        processes.push(WorkspaceProcess {
            pid,
            ppid: identity.ppid,
            process_group: identity.process_group,
            command,
            state: identity.state,
            age_secs: identity.age_secs,
            age_ms: identity
                .age_secs
                .map(|seconds| seconds.saturating_mul(1000)),
            cpu_percent: identity.cpu_percent,
            rss_bytes,
            threads: identity.threads,
            detached: job_id.is_some(),
            job_id,
            exec_operation_id,
        });
    }
    Ok(processes)
}

struct ProcessIdentity {
    ppid: u32,
    process_group: u32,
    state: String,
    age_secs: Option<u64>,
    cpu_percent: Option<f64>,
    threads: Option<u64>,
}

fn read_process_identity(pid: u32) -> Result<ProcessIdentity> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let rest = raw
        .rsplit_once(") ")
        .map(|(_, rest)| rest)
        .context("stat")?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    let state = fields.first().copied().unwrap_or("?").to_string();
    let ppid = fields.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    let process_group = fields.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
    let starttime = fields.get(19).and_then(|v| v.parse::<u64>().ok());
    let age_secs = starttime.and_then(process_age_secs);
    let threads = read_threads(pid);
    let cpu_percent = read_cpu_percent(pid, age_secs);
    Ok(ProcessIdentity {
        ppid,
        process_group,
        state,
        age_secs,
        cpu_percent,
        threads,
    })
}

/// Average CPU use since the process started.
///
/// `/proc/<pid>/stat` exposes cumulative user and system ticks. Dividing those by
/// the process's age gives a useful sample for a one-shot `ps` without sleeping in
/// the daemon; the workspace stats command remains the source for an instantaneous
/// aggregate CPU rate.
fn read_cpu_percent(pid: u32, age_secs: Option<u64>) -> Option<f64> {
    let age_secs = age_secs.filter(|age| *age > 0)?;
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = raw.rsplit_once(") ").map(|(_, rest)| rest)?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return None;
    }
    Some(((utime + stime) as f64 / ticks as f64 / age_secs as f64) * 100.0)
}

fn read_threads(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    raw.lines()
        .find_map(|line| line.strip_prefix("Threads:"))?
        .trim()
        .parse()
        .ok()
}

fn read_rss_bytes(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let kb = raw
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    Some(kb.saturating_mul(1024))
}

fn read_command(pid: u32) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let command = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    (!command.is_empty()).then_some(command)
}

fn process_age_secs(starttime_ticks: u64) -> Option<u64> {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return None;
    }
    let uptime = fs::read_to_string("/proc/uptime").ok()?;
    let uptime_secs = uptime.split_whitespace().next()?.parse::<f64>().ok()? as u64;
    Some(uptime_secs.saturating_sub(starttime_ticks / ticks as u64))
}

/// Processes attributed to a tracked background job.
pub fn detached_count(processes: &[WorkspaceProcess], runtime_pid: u32) -> usize {
    processes
        .iter()
        .filter(|process| process.pid != runtime_pid && process.job_id.is_some())
        .count()
}

/// A process group a background job belongs to, if the runtime still matches.
pub fn process_group_alive(pgid: i32, starttime_ticks: Option<u64>) -> bool {
    let Some(expected) = starttime_ticks else {
        // Without a start time a pid is only a number. It may already name an
        // unrelated process, so there is no identity to verify before using it.
        return false;
    };
    let Ok(pid) = u32::try_from(pgid) else {
        return false;
    };
    session::process_matches(pid, Some(expected))
}

/// Whether any host process still belongs to `pgid`.
///
/// The group leader can exit while a descendant that stayed in the group keeps
/// running. A TTL cancellation has to see that descendant or it will report a
/// job as cancelled while work it started is still alive.
pub fn process_group_has_members(pgid: i32, leader_starttime_ticks: Option<u64>) -> bool {
    if pgid <= 1 {
        return false;
    }
    let Some(expected) = leader_starttime_ticks else {
        return false;
    };
    let Some(pid) = u32::try_from(pgid).ok() else {
        return false;
    };
    if session::process_starttime_ticks(pid).is_ok_and(|actual| actual != expected) {
        // The leader PID now names a different process. The group id may
        // have been reused, so none of its members are this job's descendants.
        return false;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries.flatten().any(|entry| {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return false;
        };
        let Ok(pid) = name.parse::<u32>() else {
            return false;
        };
        read_process_group(pid) == Some(pgid as u32) && !process_is_zombie(pid)
    })
}

fn process_is_zombie(pid: u32) -> bool {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return true;
    };
    let Some(rest) = raw.rsplit_once(") ").map(|(_, rest)| rest) else {
        return true;
    };
    matches!(rest.split_whitespace().next(), Some("Z" | "X" | "x"))
}

fn read_process_group(pid: u32) -> Option<u32> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = raw.rsplit_once(") ").map(|(_, rest)| rest)?;
    rest.split_whitespace().nth(2)?.parse::<u32>().ok()
}

/// Whether a host process still has the identity recorded in a job.
pub fn process_matches(pid: u32, starttime_ticks: Option<u64>) -> bool {
    session::process_matches(pid, starttime_ticks)
}

#[cfg(test)]
#[path = "../../tests/src/workspace/processes.rs"]
mod tests;

/// The PID a process has inside its own PID namespace.
pub fn namespace_pid(host_pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{host_pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("NSpid:"))?;
    line.split_whitespace().skip(1).last()?.parse().ok()
}

/// Signal one process after proving it is inside the workspace namespace and
/// that the host pid still names the process the namespace lookup described.
#[derive(Debug, Clone, serde::Serialize)]
pub struct KillAllOutcome {
    pub signaled: usize,
    pub killed: usize,
    pub remaining: usize,
}

/// Terminate every process in the workspace PID namespace except its init.
///
/// The init process is the workspace runtime; signalling it would stop the
/// workspace rather than clean up one command's descendants. Signals are sent by
/// namespace pid so the same identity checks as a single-process signal apply.
pub fn kill_all_workspace_processes(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    grace_ms: u64,
) -> anyhow::Result<KillAllOutcome> {
    let metadata = crate::workspace::workspace_metadata(state_dir, sandbox, workspace)?;
    if !metadata.status.is_running() {
        anyhow::bail!("workspace {} is not running", metadata.name);
    }
    let runtime_pid = metadata
        .runtime_pid
        .ok_or_else(|| anyhow::anyhow!("workspace {} has no runtime pid", metadata.name))?;
    let targets = namespace_targets(runtime_pid)?;
    let mut signaled = 0usize;
    for pid in &targets {
        if signal_workspace_process(state_dir, sandbox, workspace, *pid, libc::SIGTERM).is_ok() {
            signaled += 1;
        }
    }
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(grace_ms.min(60_000));
    loop {
        if std::time::Instant::now() >= deadline || namespace_targets(runtime_pid)?.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let mut killed = 0usize;
    for pid in namespace_targets(runtime_pid)? {
        if signal_workspace_process(state_dir, sandbox, workspace, pid, libc::SIGKILL).is_ok() {
            killed += 1;
        }
    }
    Ok(KillAllOutcome {
        signaled,
        killed,
        remaining: namespace_targets(runtime_pid)?.len(),
    })
}

fn namespace_targets(runtime_pid: u32) -> anyhow::Result<Vec<u32>> {
    Ok(pids_in_namespace(runtime_pid)?
        .into_iter()
        .filter_map(namespace_pid)
        .filter(|pid| *pid != 1)
        .collect())
}

pub fn signal_workspace_process(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    namespace_pid_value: u32,
    signal: i32,
) -> anyhow::Result<u32> {
    let metadata = crate::workspace::workspace_metadata(state_dir, sandbox, workspace)?;
    if !metadata.status.is_running() {
        anyhow::bail!("workspace {} is not running", metadata.name);
    }
    let runtime_pid = metadata
        .runtime_pid
        .ok_or_else(|| anyhow::anyhow!("workspace {} has no runtime pid", metadata.name))?;
    let host_pid = pids_in_namespace(runtime_pid)?
        .into_iter()
        .find(|pid| namespace_pid(*pid) == Some(namespace_pid_value))
        .ok_or_else(|| anyhow::anyhow!("process {namespace_pid_value} not found in workspace"))?;
    if host_pid == 1 {
        anyhow::bail!("the workspace init process cannot be signalled directly");
    }
    let started = read_starttime(host_pid)?;
    if let Some(fd) = crate::pidfd::open_pidfd(host_pid) {
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd,
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        unsafe { libc::close(fd) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to signal process {namespace_pid_value}"));
        }
    } else {
        if read_starttime(host_pid)? != started {
            anyhow::bail!("process {namespace_pid_value} changed before it could be signalled");
        }
        let result = unsafe { libc::kill(host_pid as i32, signal) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to signal process {namespace_pid_value}"));
        }
    }
    Ok(host_pid)
}

fn read_starttime(pid: u32) -> anyhow::Result<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let rest = raw
        .rsplit_once(") ")
        .map(|(_, rest)| rest)
        .ok_or_else(|| anyhow::anyhow!("invalid stat for {pid}"))?;
    rest.split_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid start time for {pid}"))
}
