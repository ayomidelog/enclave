//! Time-integrated usage accounting for chargeback.
//!
//! The sweeper samples running workspaces each sweep and accumulates
//! workspace-seconds plus memory, CPU, and disk integrals per project into
//! `usage.json`. Sampling deltas clamp to one hour so a daemon that restarts
//! after a long stop does not bill the outage.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const FILE_VERSION: u32 = 1;
const MAX_SAMPLE_SECS: f64 = 3600.0;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectTotals {
    #[serde(default)]
    pub workspace_seconds: f64,
    #[serde(default)]
    pub memory_byte_seconds: f64,
    #[serde(default)]
    pub cpu_percent_seconds: f64,
    #[serde(default)]
    pub disk_byte_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsageFile {
    version: u32,
    last_sample_at: Option<String>,
    #[serde(default)]
    projects: BTreeMap<String, ProjectTotals>,
}

fn path(state_dir: &Path) -> PathBuf {
    state_dir.join("usage.json")
}

use std::path::PathBuf;

fn load(state_dir: &Path) -> UsageFile {
    let empty = || UsageFile {
        version: FILE_VERSION,
        last_sample_at: None,
        projects: BTreeMap::new(),
    };
    let Ok(raw) = std::fs::read(path(state_dir)) else {
        return empty();
    };
    serde_json::from_slice::<UsageFile>(&raw)
        .ok()
        .filter(|file| file.version == FILE_VERSION)
        .unwrap_or_else(empty)
}

fn persist(state_dir: &Path, file: &UsageFile) -> Result<()> {
    let raw = serde_json::to_vec_pretty(file)?;
    crate::fsutil::write_file_atomic(&path(state_dir), &raw, 0o600)
        .with_context(|| format!("failed to write {}", path(state_dir).display()))
}

/// Fold one sampling interval into the per-project totals.
pub fn sample(
    state_dir: &Path,
    running: &[(String, WorkspaceDraw)],
    now: DateTime<Utc>,
) -> Result<()> {
    let mut file = load(state_dir);
    let elapsed = file
        .last_sample_at
        .as_deref()
        .and_then(|previous| previous.parse::<DateTime<Utc>>().ok())
        .map(|previous| {
            (now - previous)
                .as_seconds_f64()
                .clamp(0.0, MAX_SAMPLE_SECS)
        })
        .unwrap_or(0.0);
    file.last_sample_at = Some(now.to_rfc3339());
    if elapsed > 0.0 {
        for (project, draw) in running {
            let totals = file.projects.entry(project.clone()).or_default();
            totals.workspace_seconds += elapsed;
            totals.memory_byte_seconds += elapsed * draw.memory_bytes as f64;
            totals.cpu_percent_seconds += elapsed * draw.cpu_percent;
            totals.disk_byte_seconds += elapsed * draw.disk_bytes as f64;
        }
    }
    persist(state_dir, &file)
}

/// One workspace's metered allocation at a sampling instant.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkspaceDraw {
    pub memory_bytes: u64,
    pub cpu_percent: f64,
    pub disk_bytes: u64,
}

#[cfg(test)]
#[path = "../../tests/src/project/accounting.rs"]
mod tests;

/// Cumulative totals for one project, if any usage was ever sampled.
pub fn totals_for(state_dir: &Path, project: &str) -> ProjectTotals {
    load(state_dir)
        .projects
        .get(project)
        .cloned()
        .unwrap_or_default()
}
