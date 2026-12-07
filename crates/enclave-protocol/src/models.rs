use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One field an `ensure` call converged: the field, the value before
/// and after (absent when the change has no meaningful before, like a
/// creation), and how it was applied (`create` or `live`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Change {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Value>,
    pub applied: String,
}

/// The POSIX kind of a listed entry: anything that is not a file,
/// directory, or symlink reports as `other`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// One directory entry from a file listing: names, POSIX kind,
/// byte size, permission bits, and RFC 3339 modification time (null
/// when the platform cannot report one).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub mode: u32,
    pub mtime: Option<String>,
}

/// A buffered exec result: exit code and terminating signal, base64
/// outputs, truncation and timing, the cwd the command effectively
/// ran in, and the job/namespace identity for follow-up calls.
/// `status`/`pid` only appear for background launches.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub signal: Option<String>,
    pub stdout_base64: String,
    pub stderr_base64: String,
    pub truncated: bool,
    pub duration_ms: u64,
    pub effective_cwd: String,
    pub job_id: Option<String>,
    pub mount_ns: Option<String>,
    pub pid_ns: Option<String>,
    pub background_job_id: Option<String>,
    pub status: Option<String>,
    pub pid: Option<u32>,
}
