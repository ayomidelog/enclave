//! Pre-upgrade checks for removed behavior.
//!
//! `migrate check` scans the audit chain for callers the next major will
//! break: requests that arrived without a client identity came over the
//! removed JSON transport, so whatever sent them must be upgraded first.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde_json::json;

use crate::audit::AuditEntry;
use crate::cli::MigrateCommands;

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_migrate_command(socket: &Path, command: MigrateCommands) -> Result<()> {
    match command {
        MigrateCommands::Check(args) => {
            let response = send_managed(socket, "audit.list", json!({ "since": args.since }))?;
            let entries: Vec<AuditEntry> = serde_json::from_value(response)?;
            let report = check_entries(&entries);
            if is_json() {
                emit_json(serde_json::to_value(&report)?)?;
            } else {
                print_report(&report);
            }
            if report.clean() {
                Ok(())
            } else {
                std::process::exit(1);
            }
        }
    }
}

/// One group of audit entries showing the same removed behavior.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct MigrationFinding {
    /// What was seen, e.g. `pre-v1-transport`.
    pub kind: String,
    /// The affected action.
    pub action: String,
    /// How many entries show it.
    pub count: usize,
    /// Sequence and timestamp of the most recent one.
    pub last_seq: u64,
    pub last_ts: String,
    /// What to do about it.
    pub advice: String,
}

/// The outcome of scanning entries for removed behavior.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct MigrationReport {
    pub entries_scanned: usize,
    pub findings: Vec<MigrationFinding>,
}

impl MigrationReport {
    pub(crate) fn clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Find removed behavior in audit entries.
///
/// Every request the v1 API serves carries a client identity; entries
/// without one predate the transport cut and name callers that must move.
pub(crate) fn check_entries(entries: &[AuditEntry]) -> MigrationReport {
    let mut groups: BTreeMap<String, MigrationFinding> = BTreeMap::new();
    for entry in entries {
        let identified = entry
            .client
            .as_deref()
            .is_some_and(|client| !client.is_empty());
        if identified {
            continue;
        }
        groups
            .entry(entry.action.clone())
            .and_modify(|finding| {
                finding.count += 1;
                if entry.seq >= finding.last_seq {
                    finding.last_seq = entry.seq;
                    finding.last_ts = entry.ts.clone();
                }
            })
            .or_insert_with(|| MigrationFinding {
                kind: "pre-v1-transport".to_string(),
                action: entry.action.clone(),
                count: 1,
                last_seq: entry.seq,
                last_ts: entry.ts.clone(),
                advice: "upgrade the caller to a client that speaks the v1 HTTP API".to_string(),
            });
    }
    MigrationReport {
        entries_scanned: entries.len(),
        findings: groups.into_values().collect(),
    }
}

fn print_report(report: &MigrationReport) {
    if report.clean() {
        println!(
            "no removed behavior in {} audit entries",
            report.entries_scanned
        );
        return;
    }
    println!(
        "found {} removed behaviors in {} audit entries:",
        report.findings.len(),
        report.entries_scanned
    );
    for finding in &report.findings {
        println!(
            "- {}: action '{}' ({} calls, last seq {} at {}): {}",
            finding.kind,
            finding.action,
            finding.count,
            finding.last_seq,
            finding.last_ts,
            finding.advice
        );
    }
}

#[cfg(test)]
#[path = "../../tests/src/commands/migrate.rs"]
mod tests;
