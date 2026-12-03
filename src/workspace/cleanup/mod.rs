//! Workspace teardown: releasing the host resources a workspace owns.
//!
//! Two callers exist. A stop releases the runtime, cgroups, network state,
//! storage mounts, and `/tmp` while keeping the workspace's files and registry
//! record. A destroy does the same and then removes the files and the record.
//!
//! Both accept a [`CleanupMode`]. Normal mode refuses to report success while
//! anything is still held, so a command that returns clean has actually left the
//! host clean. Force mode gives that guarantee up deliberately: it releases what
//! it can, never touches a resource whose ownership it cannot prove, and reports
//! exactly what it retained so `enclave doctor --repair` can finish the job.

mod artifacts;
mod batch;
mod cgroups;

use serde::{Deserialize, Serialize};

use crate::sandbox::SandboxMetadata;

use super::types::WorkspaceMetadata;

pub(super) use artifacts::{
    cleanup_workspace_artifacts, remove_workspace_directory_after_record_removal,
};
pub(super) use batch::{
    format_network_cleanup_error, run_workspace_stop_cleanup, run_workspace_stop_cleanups,
};
pub(super) use cgroups::remove_workspace_cgroups;

/// A workspace and the sandbox it belongs to, as needed for teardown.
pub(super) struct WorkspaceStopCleanup {
    pub(super) sandbox: SandboxMetadata,
    pub(super) workspace: WorkspaceMetadata,
}

/// How much cleanup a destructive command requires before it reports success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CleanupMode {
    /// Every mandatory resource must be released. Anything still held fails the
    /// command and the registry record is retained.
    #[default]
    Normal,
    /// Release what can be released and retain the rest. The registry record is
    /// removed either way, so the retained host state is the operator's to
    /// finish with `enclave doctor --repair`.
    Force,
}

impl CleanupMode {
    pub fn is_force(self) -> bool {
        matches!(self, Self::Force)
    }

    /// Lowercase label used in command output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Force => "force",
        }
    }
}

/// A host resource that a teardown could not release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedResource {
    pub resource: String,
    pub detail: String,
}

/// The `recovery` object a `CLEANUP_INCOMPLETE` error carries.
///
/// The residual list names what is still held; the doctor command is the exact
/// invocation that retries the release.
pub fn recovery_details(residual: &[RetainedResource]) -> serde_json::Value {
    serde_json::json!({
        "recovery": {
            "residual": residual,
            "doctor": "enclave doctor --repair",
        },
    })
}

pub(crate) const INCOMPLETE_LOG: &str = "cleanup-incomplete.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IncompleteCleanup {
    pub at: String,
    pub sandbox: String,
    pub workspace: String,
    pub phase: String,
    pub detail: String,
}

/// Persist an unfinished cleanup so `doctor` keeps reporting it until a later
/// teardown or repair resolves the workspace.
pub(crate) fn record_incomplete(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    phase: &str,
    detail: &str,
) {
    let entry = IncompleteCleanup {
        at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        sandbox: sandbox.to_string(),
        workspace: workspace.to_string(),
        phase: phase.to_string(),
        detail: detail.to_string(),
    };
    let line = match serde_json::to_string(&entry) {
        Ok(line) => line,
        Err(error) => {
            tracing::warn!("failed to encode an incomplete-cleanup entry: {error}");
            return;
        }
    };
    let log = state_dir.join(INCOMPLETE_LOG);
    if let Err(error) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .and_then(|mut file| {
            use std::io::Write;
            writeln!(file, "{line}")
        })
    {
        tracing::warn!("failed to record an incomplete cleanup: {error:#}");
    }
}

pub(crate) fn read_incomplete(state_dir: &std::path::Path) -> Vec<IncompleteCleanup> {
    let raw = std::fs::read_to_string(state_dir.join(INCOMPLETE_LOG)).unwrap_or_default();
    raw.lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

pub(crate) fn write_incomplete(
    state_dir: &std::path::Path,
    entries: &[IncompleteCleanup],
) -> std::io::Result<()> {
    let mut out = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry).unwrap_or_default();
        if line.is_empty() {
            continue;
        }
        out.push_str(&line);
        out.push('\n');
    }
    std::fs::write(state_dir.join(INCOMPLETE_LOG), out)
}

/// What a teardown released and what it had to leave behind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupOutcome {
    /// The workspace files were removed.
    pub files_removed: bool,
    /// Resources that are still held, reported in force mode.
    pub retained: Vec<RetainedResource>,
}

impl CleanupOutcome {
    /// Every mandatory resource was released.
    pub fn is_complete(&self) -> bool {
        self.files_removed && self.retained.is_empty()
    }

    /// One line naming everything that was left behind.
    pub fn retained_summary(&self) -> String {
        retained_summary(&self.retained)
    }
}

/// One line naming every retained resource, in the order they were recorded.
///
/// Three report types carry a `retained` list — this one, a workspace destroy, and a
/// sandbox destroy — and all three render it the same way. Keeping the rendering here
/// means a change to the format is one edit rather than three that can drift.
pub(crate) fn retained_summary(retained: &[RetainedResource]) -> String {
    retained
        .iter()
        .map(|item| format!("{}: {}", item.resource, item.detail))
        .collect::<Vec<_>>()
        .join("; ")
}
