//! What a workspace command reports back.
//!
//! Each of these is the response of one command, so the shapes are grouped by
//! the command they answer rather than by the fields they happen to share.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::limits::WorkspaceLimits;
use super::metadata::TemplateRef;
use super::status::WorkspaceStatus;
use crate::sandbox::SandboxLimits;
use crate::workspace::ports::PublishedPortStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceExecResult {
    #[serde(default)]
    pub job_id: Option<String>,
    pub exit_code: i32,
    #[serde(default)]
    pub signal: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub mount_ns: String,
    pub pid_ns: String,
    /// The tracked job this command created, when it was run as a background job.
    #[serde(default)]
    pub background_job_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceResizeResult {
    pub workspace_id: String,
    pub workspace_name: String,
    /// The managed disk before and after, where `None` is a workspace whose storage
    /// Enclave does not manage and whose disk therefore cannot be resized.
    #[serde(default)]
    pub previous_disk_bytes: Option<u64>,
    #[serde(default)]
    pub new_disk_bytes: Option<u64>,
    #[serde(default)]
    pub previous_memory_bytes: Option<u64>,
    #[serde(default)]
    pub new_memory_bytes: Option<u64>,
    pub restarted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceCpResult {
    pub workspace_id: String,
    pub workspace_name: String,
    pub logical_bytes: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceListItem {
    pub id: String,
    pub name: String,
    pub status: WorkspaceStatus,
    /// Last client request against this workspace (capacity/eviction input).
    #[serde(default)]
    pub last_request_at: Option<String>,
    #[serde(default)]
    pub last_process_activity_at: Option<String>,
    #[serde(default)]
    pub last_stopped_at: Option<String>,
    /// `keep_running` workspaces are never eviction candidates.
    #[serde(default)]
    pub keep_running: bool,
    /// An unexpired lease currently targets this workspace (or its sandbox).
    #[serde(default)]
    pub leased: bool,
    #[serde(default)]
    pub lease_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceStatusReport {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub allocated_path: String,
    pub status: WorkspaceStatus,
    pub process_count: usize,
    #[serde(default)]
    pub task_count: Option<u64>,
    pub resource_usage: Option<String>,
    #[serde(default)]
    pub last_request_at: Option<String>,
    #[serde(default)]
    pub last_process_activity_at: Option<String>,
    #[serde(default)]
    pub last_stopped_at: Option<String>,
    #[serde(default)]
    pub keep_running: bool,
    #[serde(default)]
    pub clear_tmp_on_restart: bool,
    #[serde(default)]
    pub idle_stop_after_secs: Option<u64>,
    #[serde(default)]
    pub destroy_after_secs: Option<u64>,
    #[serde(default)]
    pub limits: WorkspaceLimits,
    #[serde(default)]
    pub sandbox_limits: SandboxLimits,
    #[serde(default)]
    pub published_ports: Vec<PublishedPortStatus>,
    /// The template version this workspace was instantiated from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<TemplateRef>,
    /// Newest semver-compatible template version when one is newer than used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_update: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuStats {
    pub usage_usec: Option<u64>,
    /// Percent of one CPU from usage deltas; absent until a second sample.
    pub percent: Option<f64>,
    pub limit_percent: Option<f64>,
    pub throttled_usec: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStats {
    pub current_bytes: Option<u64>,
    pub peak_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub oom_kills: Option<u64>,
    pub swap_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskStats {
    /// Bytes used on the workspace filesystem; for directory-backed
    /// workspaces this is the host filesystem, not just the workspace.
    pub used_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub inodes_used: Option<u64>,
    pub quota_backed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PidsStats {
    /// Distinct processes in the workspace cgroup.
    pub process_count: usize,
    /// Tasks, including threads, as counted by cgroup `pids.current`.
    pub task_count: Option<u64>,
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IoStats {
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    /// Operation counts exist only on the cgroup path, never the proc fallback.
    pub read_iops: Option<u64>,
    pub write_iops: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStats {
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub connections: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleStats {
    pub state: String,
    pub last_activity_at: Option<String>,
    pub idle_for_ms: Option<u64>,
    pub idle_stop_in_ms: Option<u64>,
    pub keep_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStatsReport {
    pub id: String,
    pub sandbox_id: String,
    pub name: String,
    pub status: WorkspaceStatus,
    pub pid: Option<u32>,
    pub cpu: CpuStats,
    pub memory: MemoryStats,
    pub disk: DiskStats,
    pub pids: PidsStats,
    pub io: IoStats,
    pub network: NetworkStats,
    pub lifecycle: LifecycleStats,
}

/// A workspace whose stats could not be collected, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingStats {
    pub sandbox_id: String,
    pub workspace_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsCollection {
    pub reports: Vec<WorkspaceStatsReport>,
    #[serde(default)]
    pub missing: Vec<MissingStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRuntimeInfo {
    pub sandbox_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub runtime_pid: u32,
    pub runtime_starttime_ticks: u64,
    pub sandbox_rootfs_path: String,
    /// Cgroup that holds the workspace's processes, when the host enforces
    /// limits with cgroup v2. Callers that spawn helpers into the workspace
    /// must attach them here so the workspace limits apply to them.
    #[serde(default)]
    pub cgroup_path: Option<String>,
    /// Lease token held while a CLI is directly attached to this runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_lease: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLogsResult {
    pub content: String,
    #[serde(default)]
    pub next_offset: u64,
    #[serde(default)]
    pub reset: bool,
    /// Identity of the log file these offsets refer to.
    ///
    /// A follower passes it back with its offset. If the file has been replaced
    /// since — the same path now names a different inode — the offsets no
    /// longer describe the content, so the daemon answers with a reset instead
    /// of a slice of unrelated bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    /// Whether more content is already waiting beyond this response.
    ///
    /// A follow poll returns a bounded chunk, so the follower needs to know
    /// whether to come back immediately or to wait for new output.
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSnapshotInfo {
    pub name: String,
    pub created_at: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub keep: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSnapshotArchiveInfo {
    pub name: String,
    pub archive_path: String,
}
