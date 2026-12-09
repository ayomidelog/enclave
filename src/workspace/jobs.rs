//! Durable records for commands running in workspaces.
//!
//! A job record answers what a workspace is running, not whether the daemon is
//! still alive to supervise it. It carries the command line, the process-group
//! identity, the mode, and the terminal outcome. The live daemon keeps the
//! command lease separately, so an idle sweep never mistakes a running
//! foreground command for an abandoned workspace.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::workspace::activity::{now, parse_timestamp};

const JOBS_DIR: &str = "jobs";

/// How long a finished job stays on disk, and how many per workspace.
///
/// Every exec writes a record and nothing used to delete them, so a daemon that
/// serves heavy churn for weeks accumulates hundreds of thousands of files and
/// every sweep parses all of them. Retention keeps `workspace jobs` useful (the
/// newest records survive) while bounding that scan. Running jobs are never
/// purged. `ENCLAVE_JOB_RETENTION_SECS` and `ENCLAVE_JOB_RETENTION_COUNT`
/// override the defaults; a zero count keeps only running jobs.
const DEFAULT_RETENTION_SECS: i64 = 24 * 60 * 60;
const DEFAULT_RETENTION_COUNT: usize = 200;

#[derive(Debug, Clone, Copy)]
pub struct JobRetention {
    pub max_age_secs: i64,
    pub max_terminal_per_workspace: usize,
}

impl JobRetention {
    pub fn from_env() -> Self {
        let max_age_secs = std::env::var("ENCLAVE_JOB_RETENTION_SECS")
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_RETENTION_SECS);
        let max_terminal_per_workspace = std::env::var("ENCLAVE_JOB_RETENTION_COUNT")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(DEFAULT_RETENTION_COUNT);
        Self {
            max_age_secs,
            max_terminal_per_workspace,
        }
    }
}

/// Whether a job holds the workspace open for a caller or runs detached.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum JobMode {
    Foreground,
    Background,
}

impl JobMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Background => "background",
        }
    }
}

/// The lifecycle state of one job.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    Running,
    Exited,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One command run through the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub sandbox_id: String,
    pub workspace_id: String,
    pub mode: JobMode,
    pub command: Vec<String>,
    pub started_at: String,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub starttime_ticks: Option<u64>,
    #[serde(default)]
    pub process_group: Option<i32>,
    pub status: JobStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Optional background lifetime. A zero value means no TTL.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Whether this background job keeps its workspace from being idle-stopped.
    #[serde(default)]
    pub keep_running: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// The operation that started this command, when it came from a request.
    #[serde(default)]
    pub exec_operation_id: Option<String>,
}

impl JobRecord {
    pub fn new(sandbox_id: &str, workspace_id: &str, mode: JobMode, command: &[String]) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            sandbox_id: sandbox_id.to_string(),
            workspace_id: workspace_id.to_string(),
            mode,
            command: command.to_vec(),
            started_at: now(),
            finished_at: None,
            pid: None,
            starttime_ticks: None,
            process_group: None,
            status: JobStatus::Running,
            exit_code: None,
            ttl_secs: None,
            keep_running: false,
            error: None,
            exec_operation_id: crate::operation::current(),
        }
    }

    pub fn command_line(&self) -> String {
        self.command.join(" ")
    }

    /// Whether a background job has outlived its explicit TTL.
    pub fn expired(&self, at: chrono::DateTime<chrono::Utc>) -> bool {
        let Some(ttl) = self.ttl_secs.filter(|ttl| *ttl > 0) else {
            return false;
        };
        parse_timestamp(&self.started_at)
            .is_some_and(|started| (at - started).num_seconds() >= ttl as i64)
    }
}

/// The directory holding all job records.
pub fn jobs_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(JOBS_DIR)
}

fn job_path(state_dir: &Path, job_id: &str) -> Result<PathBuf> {
    if job_id.is_empty()
        || !job_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("invalid job id {job_id:?}");
    }
    Ok(jobs_dir(state_dir).join(format!("{job_id}.json")))
}

/// Write a job record atomically.
pub fn persist(state_dir: &Path, job: &JobRecord) -> Result<()> {
    fs::create_dir_all(jobs_dir(state_dir))
        .with_context(|| format!("failed to create {}", jobs_dir(state_dir).display()))?;
    let path = job_path(state_dir, &job.id)?;
    let raw = serde_json::to_vec_pretty(job)?;
    // Best-effort durability: a job record describes a live process, so a crash
    // that loses the newest write leaves either no record or an older one for a
    // job that is dead either way. Readers tolerate both (list skips, load
    // errors cleanly), while an fsync here costs a full disk round trip on
    // every spawn and every completion, twice per detached launch.
    crate::fsutil::write_file_atomic_with(&path, &raw, 0o600, crate::fsutil::Durability::BestEffort)
        .with_context(|| format!("failed to persist job {}", path.display()))
}

/// Read one job record.
pub fn load(state_dir: &Path, job_id: &str) -> Result<JobRecord> {
    let path = job_path(state_dir, job_id)?;
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read job {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("invalid job record {}", path.display()))
}

/// Every job record, oldest first.
pub fn list(state_dir: &Path) -> Result<Vec<JobRecord>> {
    let dir = jobs_dir(state_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", dir.display()))
        }
    };
    let mut jobs = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.path().extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let raw = match fs::read_to_string(entry.path()) {
            Ok(raw) => raw,
            // Vanished between listing and reading: skip, do not fail list.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if let Ok(job) = serde_json::from_str::<JobRecord>(&raw) {
            jobs.push(job);
        }
    }
    jobs.sort_by(|a, b| a.started_at.cmp(&b.started_at));
    Ok(jobs)
}

/// Jobs for one workspace, oldest first.
pub fn list_for_workspace(
    state_dir: &Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<Vec<JobRecord>> {
    Ok(list(state_dir)?
        .into_iter()
        .filter(|job| job.sandbox_id == sandbox_id && job.workspace_id == workspace_id)
        .collect())
}

/// Finish a job only if it is still running.
///
/// A TTL cancellation and the supervisor thread that observes the resulting
/// signal can race. The terminal state that got there first wins; a later
/// `wait()` result must not turn a deliberate cancellation into a failure.
pub fn finish_if_running(
    state_dir: &Path,
    job_id: &str,
    status: JobStatus,
    exit_code: Option<i32>,
    error: Option<String>,
) -> Result<bool> {
    let mut job = load(state_dir, job_id)?;
    if job.status != JobStatus::Running {
        return Ok(false);
    }
    job.status = status;
    job.exit_code = exit_code;
    job.error = error;
    job.finished_at = Some(now());
    persist(state_dir, &job)?;
    Ok(true)
}

const CANCEL_TERM_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
const CANCEL_KILL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(25);

/// Whether any member of the job's group is still running.
fn job_group_survives(job: &JobRecord) -> bool {
    match job.process_group {
        Some(pgid) => {
            super::processes::process_group_alive(pgid, job.starttime_ticks)
                || super::processes::process_group_has_members(pgid, job.starttime_ticks)
        }
        None => false,
    }
}

fn wait_group_gone(job: &JobRecord, grace: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + grace;
    loop {
        if !job_group_survives(job) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(CANCEL_POLL);
    }
}

/// Cancel one tracked job after proving its process group still belongs to it.
///
/// Escalates SIGTERM → grace → SIGKILL → confirm, and only then records the
/// cancellation: a group that ignored SIGTERM must not be reported cancelled
/// while its work keeps running. Survivors after SIGKILL (uninterruptible
/// sleep) are persisted with the reason noted and reported as an error, so
/// the record never calmly claims a death that did not happen.
pub fn cancel(state_dir: &Path, job_id: &str, reason: &str) -> Result<(JobRecord, bool)> {
    let mut job = load(state_dir, job_id)?;
    if job.status.is_terminal() {
        return Ok((job, false));
    }
    let mut survivors = false;
    if job_group_survives(&job) {
        let pgid = job.process_group.expect("surviving group has a pgid");
        let leader = u32::try_from(pgid).unwrap_or(0);
        let signal = |sig: i32| {
            // Identity-checked: refuses when the leader pid has been recycled.
            match super::session::signal_process_group(leader, job.starttime_ticks, pgid, sig) {
                Ok(()) => Ok(()),
                Err(error) => {
                    // The group vanished or changed identity between the
                    // alive check and the signal: nothing of ours remains.
                    // A refusal while members survive is a real failure.
                    if job_group_survives(&job) {
                        Err(error)
                    } else {
                        Ok(())
                    }
                }
            }
        };
        signal(libc::SIGTERM)?;
        if !wait_group_gone(&job, CANCEL_TERM_GRACE) {
            signal(libc::SIGKILL)?;
            survivors = !wait_group_gone(&job, CANCEL_KILL_GRACE);
        }
    } else if let (Some(pid), Some(starttime)) = (job.pid, job.starttime_ticks) {
        // No process group (detached helpers tracked by pid, or identity
        // not yet persisted): signal the pid itself, identity-checked,
        // instead of falsely recording Cancelled while it keeps running.
        let alive = || super::session::process_matches(pid, Some(starttime));
        if alive() {
            super::session::send_signal(pid, libc::SIGTERM)?;
            let deadline = std::time::Instant::now() + CANCEL_TERM_GRACE;
            while alive() && std::time::Instant::now() < deadline {
                std::thread::sleep(CANCEL_POLL);
            }
            if alive() {
                super::session::send_signal(pid, libc::SIGKILL)?;
                let deadline = std::time::Instant::now() + CANCEL_KILL_GRACE;
                while alive() && std::time::Instant::now() < deadline {
                    std::thread::sleep(CANCEL_POLL);
                }
                survivors = alive();
            }
        }
    }
    job.status = JobStatus::Cancelled;
    job.finished_at = Some(now());
    let survivor_desc = match job.process_group {
        Some(pgid) => format!("process group {pgid}"),
        None => format!("process pid {:?}", job.pid),
    };
    job.error = Some(if survivors {
        format!("{reason}; {survivor_desc} survived SIGKILL")
    } else {
        reason.to_string()
    });
    persist(state_dir, &job)?;
    if survivors {
        bail!("job {job_id} {survivor_desc} survived SIGKILL; recorded cancelled with survivors noted");
    }
    Ok((job, true))
}

/// Mark every running job owned by a workspace as cancelled.
///
/// A workspace stop kills the runtime cgroup, including detached jobs. Their
/// durable records must say that happened rather than remain `running` until the
/// next daemon startup notices the process groups are gone.
pub fn cancel_running_for_workspace(
    state_dir: &Path,
    sandbox_id: &str,
    workspace_id: &str,
    reason: &str,
) -> Result<usize> {
    let mut changed = 0usize;
    for mut job in list_for_workspace(state_dir, sandbox_id, workspace_id)? {
        if job.status != JobStatus::Running {
            continue;
        }
        job.status = JobStatus::Cancelled;
        job.finished_at = Some(now());
        job.error = Some(reason.to_string());
        persist(state_dir, &job)?;
        changed += 1;
    }
    Ok(changed)
}

/// Delete finished job records beyond retention, keeping the newest.
///
/// Running jobs are never touched: only terminal records older than `max_age`
/// or beyond the newest `max_terminal_per_workspace` per workspace are removed.
/// Returns the number of files deleted. A record whose timestamps cannot be
/// parsed sorts newest, so an age purge never deletes evidence it cannot date
/// (the per-workspace count cap still bounds the total).
pub fn purge_terminal_beyond_retention(
    state_dir: &Path,
    retention: JobRetention,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<usize> {
    let mut removed = 0usize;
    // Corrupt records are invisible to list() and could never be purged;
    // remove unparseable files once they age past the retention window.
    if let Ok(entries) = fs::read_dir(jobs_dir(state_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let raw = match fs::read_to_string(&path) {
                Ok(raw) => raw,
                Err(_) => continue,
            };
            if serde_json::from_str::<JobRecord>(&raw).is_ok() {
                continue;
            }
            let aged = entry
                .metadata()
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .is_some_and(|modified| {
                    let age = std::time::SystemTime::now()
                        .duration_since(modified)
                        .unwrap_or_default();
                    age.as_secs() > retention.max_age_secs.max(0) as u64
                });
            if aged && fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
    }
    let mut by_workspace: std::collections::BTreeMap<(String, String), Vec<JobRecord>> =
        std::collections::BTreeMap::new();
    for job in list(state_dir)? {
        if job.status.is_terminal() {
            by_workspace
                .entry((job.sandbox_id.clone(), job.workspace_id.clone()))
                .or_default()
                .push(job);
        }
    }
    for jobs in by_workspace.values() {
        let mut jobs = jobs.clone();
        // Newest first; unparseable timestamps sort newest so they survive.
        jobs.sort_by(|a, b| {
            // Descending, with unparseable (None) timestamps first: Option's
            // own Ord ranks None below Some, which under descending order
            // deleted the undateable records first - the opposite of the
            // policy stated above. Map None to the newest position.
            let ord = match (record_finished_at(a), record_finished_at(b)) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(a_finished), Some(b_finished)) => b_finished.cmp(&a_finished),
            };
            ord.then_with(|| b.started_at.cmp(&a.started_at))
        });
        for (index, job) in jobs.iter().enumerate() {
            let too_old = record_finished_at(job).is_some_and(|finished| {
                now.signed_duration_since(finished).num_seconds() > retention.max_age_secs
            });
            let beyond_count = index >= retention.max_terminal_per_workspace;
            if too_old || beyond_count {
                if let Ok(path) = job_path(state_dir, &job.id) {
                    if std::fs::remove_file(&path).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
    }
    Ok(removed)
}

/// When a terminal record finished, falling back to when it started.
///
/// `None` means neither timestamp parses; callers treat that as newest.
fn record_finished_at(job: &JobRecord) -> Option<chrono::DateTime<chrono::Utc>> {
    job.finished_at
        .as_deref()
        .and_then(parse_timestamp)
        .or_else(|| parse_timestamp(&job.started_at))
}

#[cfg(test)]
#[path = "../../tests/src/workspace/jobs.rs"]
mod tests;

/// A short label for a command line that is safe to show in a status table.
pub fn describe_command(command: &[String]) -> String {
    const LIMIT: usize = 160;
    let rendered = command.join(" ");
    if rendered.chars().count() <= LIMIT {
        return rendered;
    }
    let mut shortened = rendered.chars().take(LIMIT).collect::<String>();
    shortened.push_str("...");
    shortened
}
