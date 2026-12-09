use std::fs;
use std::path::Path;

use crate::operation::OperationStatus;

use super::DoctorCheck;

/// Report records that are open without an operation behind them.
///
/// A record is written before its operation starts and closed when it finishes,
/// so an open record normally means the operation is running right now. That is
/// not a finding: `running` names the ids the daemon is currently executing, and
/// those are expected to be open. What is left over is an operation whose daemon
/// died before it could write its outcome, which is what this reports.
pub(crate) fn check_operation_journal(
    state_dir: &Path,
    running: &std::collections::BTreeSet<String>,
) -> DoctorCheck {
    let name = "operation_journal";
    let mut unfinished = Vec::new();
    let mut malformed = 0usize;
    let roots = match crate::project::operation_roots(state_dir) {
        Ok(roots) => roots,
        Err(error) => {
            return DoctorCheck::warn(
                name,
                &format!("failed to enumerate operation journals: {error:#}"),
            )
        }
    };
    let mut found = false;
    for root in roots {
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return DoctorCheck::warn(
                    name,
                    &format!("failed to read {}: {error}", root.display()),
                )
            }
        };
        found = true;
        for entry in entries.flatten() {
            if entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                != Some("json")
            {
                continue;
            }
            match fs::read(entry.path()).ok().and_then(|raw| {
                serde_json::from_slice::<crate::operation::OperationRecord>(&raw).ok()
            }) {
                Some(record)
                    if matches!(
                        record.status,
                        OperationStatus::Planned
                            | OperationStatus::Queued
                            | OperationStatus::Running
                    ) =>
                {
                    if !running.contains(&record.id) {
                        unfinished
                            .push(format!("{} {} ({})", record.id, record.kind, record.target));
                    }
                }
                Some(_) => {}
                None => malformed += 1,
            }
        }
    }
    if !found {
        return DoctorCheck::ok(name, "no operation journal exists");
    }
    if malformed > 0 || !unfinished.is_empty() {
        let mut details = Vec::new();
        if !unfinished.is_empty() {
            details.push(format!("unfinished: {}", unfinished.join("; ")));
        }
        if malformed > 0 {
            details.push(format!("{malformed} malformed journal file(s)"));
        }
        DoctorCheck::warn(name, &details.join("; "))
    } else {
        DoctorCheck::ok(name, "all operation journal records are terminal")
    }
}
