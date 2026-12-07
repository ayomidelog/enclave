//! Long-range per-project usage history.
//!
//! The sweeper folds every sample into cumulative chargeback totals in
//! `usage.json`, but totals cannot answer "what did this project use last
//! Tuesday" or feed a dashboard. This module keeps the raw samples: one JSON
//! line per project per sweep in a per-day file under `usage-history/`, with
//! old days purged by retention. Queries bucket the raw samples into minute,
//! hour, or day buckets over a requested range.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::accounting::WorkspaceDraw;

const HISTORY_DIR: &str = "usage-history";
/// How many days of raw samples are kept. Old day files are deleted when a new
/// sample is recorded. `ENCLAVE_USAGE_HISTORY_DAYS` overrides; unparseable and
/// non-positive values fall back to the default.
const DEFAULT_RETENTION_DAYS: i64 = 30;

/// One project's metered allocation at a sampling instant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSample {
    pub ts: String,
    pub project: String,
    pub workspaces: usize,
    pub memory_bytes: u64,
    pub cpu_percent: f64,
    pub disk_bytes: u64,
}

/// One bucket of history: the average draw over the bucket plus the peak
/// workspace count and how many raw samples the bucket holds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct UsageBucket {
    pub start: String,
    pub samples: usize,
    pub workspaces_avg: f64,
    pub workspaces_max: usize,
    pub memory_bytes_avg: f64,
    pub cpu_percent_avg: f64,
    pub disk_bytes_avg: f64,
}

/// Query granularity: raw samples or averaged buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granularity {
    Raw,
    Minute,
    Hour,
    Day,
}

impl Granularity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "raw" => Some(Self::Raw),
            "minute" => Some(Self::Minute),
            "hour" => Some(Self::Hour),
            "day" => Some(Self::Day),
            _ => None,
        }
    }

    fn bucket_secs(self) -> Option<i64> {
        match self {
            Self::Raw => None,
            Self::Minute => Some(60),
            Self::Hour => Some(3600),
            Self::Day => Some(86400),
        }
    }
}

fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join(HISTORY_DIR)
}

fn day_file(state_dir: &Path, day: &str) -> PathBuf {
    dir(state_dir).join(format!("{day}.jsonl"))
}

fn retention_days() -> i64 {
    std::env::var("ENCLAVE_USAGE_HISTORY_DAYS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_RETENTION_DAYS)
}

/// Append one sample per project and purge day files beyond retention.
///
/// `running` groups one draw per running workspace; draws for the same project
/// are summed into that project's sample. An empty sweep still advances
/// retention so an idle daemon does not keep history forever.
pub fn record(
    state_dir: &Path,
    running: &[(String, WorkspaceDraw)],
    now: DateTime<Utc>,
) -> Result<()> {
    let mut grouped: BTreeMap<&str, (usize, u64, f64, u64)> = BTreeMap::new();
    for (project, draw) in running {
        let entry = grouped.entry(project.as_str()).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(draw.memory_bytes);
        entry.2 += draw.cpu_percent;
        entry.3 = entry.3.saturating_add(draw.disk_bytes);
    }
    if !grouped.is_empty() {
        std::fs::create_dir_all(dir(state_dir))
            .with_context(|| format!("failed to create {}", dir(state_dir).display()))?;
        let day = now.format("%Y-%m-%d").to_string();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(day_file(state_dir, &day))
            .with_context(|| format!("failed to open usage history for {day}"))?;
        let ts = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for (project, (workspaces, memory_bytes, cpu_percent, disk_bytes)) in &grouped {
            let sample = UsageSample {
                ts: ts.clone(),
                project: project.to_string(),
                workspaces: *workspaces,
                memory_bytes: *memory_bytes,
                cpu_percent: *cpu_percent,
                disk_bytes: *disk_bytes,
            };
            writeln!(file, "{}", serde_json::to_string(&sample)?)?;
        }
        file.flush()?;
    }
    purge_old_days(state_dir, now);
    Ok(())
}

/// Delete day files older than the retention window. Best-effort: a file that
/// cannot be parsed or removed is left for the next sweep.
fn purge_old_days(state_dir: &Path, now: DateTime<Utc>) {
    let cutoff = (now - chrono::Duration::days(retention_days()))
        .format("%Y-%m-%d")
        .to_string();
    let Ok(entries) = std::fs::read_dir(dir(state_dir)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(day) = name.strip_suffix(".jsonl") else {
            continue;
        };
        // Day names are zero-padded ISO dates, so string order is date order.
        if day < cutoff.as_str() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Query history for one project over `[from, to)`, bucketed by granularity.
///
/// Day files outside the range are never opened. Corrupt lines are skipped: a
/// torn tail from a crashed sweep must not fail the whole query.
pub fn query(
    state_dir: &Path,
    project: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    granularity: Granularity,
) -> Result<Vec<UsageBucket>> {
    let mut days = Vec::new();
    let mut day = from.date_naive();
    let last = to.date_naive();
    while day <= last {
        days.push(day.format("%Y-%m-%d").to_string());
        day += chrono::Duration::days(1);
    }
    let mut samples = Vec::new();
    for day in days {
        let path = day_file(state_dir, &day);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let Ok(sample) = serde_json::from_str::<UsageSample>(line) else {
                continue;
            };
            if sample.project != project {
                continue;
            }
            let Ok(ts) = sample.ts.parse::<DateTime<Utc>>() else {
                continue;
            };
            if ts >= from && ts < to {
                samples.push((ts, sample));
            }
        }
    }
    samples.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(bucket(samples, granularity))
}

fn bucket(
    samples: Vec<(DateTime<Utc>, UsageSample)>,
    granularity: Granularity,
) -> Vec<UsageBucket> {
    let Some(bucket_secs) = granularity.bucket_secs() else {
        return samples
            .into_iter()
            .map(|(_, sample)| UsageBucket {
                start: sample.ts,
                samples: 1,
                workspaces_avg: sample.workspaces as f64,
                workspaces_max: sample.workspaces,
                memory_bytes_avg: sample.memory_bytes as f64,
                cpu_percent_avg: sample.cpu_percent,
                disk_bytes_avg: sample.disk_bytes as f64,
            })
            .collect();
    };
    let mut buckets: BTreeMap<i64, Vec<UsageSample>> = BTreeMap::new();
    for (ts, sample) in samples {
        buckets
            .entry(ts.timestamp() / bucket_secs)
            .or_default()
            .push(sample);
    }
    buckets
        .into_iter()
        .map(|(key, members)| {
            let start = DateTime::from_timestamp(key * bucket_secs, 0)
                .map(|ts| ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_default();
            let count = members.len() as f64;
            UsageBucket {
                start,
                samples: members.len(),
                workspaces_avg: members.iter().map(|s| s.workspaces as f64).sum::<f64>() / count,
                workspaces_max: members.iter().map(|s| s.workspaces).max().unwrap_or(0),
                memory_bytes_avg: members.iter().map(|s| s.memory_bytes as f64).sum::<f64>()
                    / count,
                cpu_percent_avg: members.iter().map(|s| s.cpu_percent).sum::<f64>() / count,
                disk_bytes_avg: members.iter().map(|s| s.disk_bytes as f64).sum::<f64>() / count,
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "../../tests/src/project/history.rs"]
mod tests;
