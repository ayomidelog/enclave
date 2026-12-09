//! The journal directory: reading it, closing what a dead daemon left open, and
//! keeping it bounded.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::fsutil::Durability;

use super::journal::persist_record;
use super::record::{OperationRecord, OperationStatus};

/// Close every record that is still open, recording `reason` as its outcome.
///
/// An operation whose daemon died never writes its own outcome, because the
/// process that would have written it is gone. The record then stays `planned`
/// or `running` forever, so the journal becomes a growing list of operations
/// that look like they are still in flight, and doctor reports each one on every
/// run.
///
/// The daemon calls this once at startup, before it serves a request. At that
/// moment nothing can be in flight, so every open record belongs to a previous
/// daemon and its outcome is knowable: it was interrupted. The caller reconciles
/// the targets' actual state first, so the reason it passes describes what
/// recovery did rather than only that something stopped.
pub fn close_unfinished_records(state_dir: &Path, reason: &str) -> Result<Vec<String>> {
    let mut closed = Vec::new();
    for root in crate::project::operation_roots(state_dir)? {
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to read operation journal {}", root.display())
                })
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let raw = match fs::read(&path) {
                Ok(raw) => raw,
                Err(error) => {
                    // Named loudly: silently skipping here leaves the record
                    // planned forever - the stuck state this function exists
                    // to clear - with no operator-visible trace.
                    tracing::warn!(
                        "skipping unreadable operation journal {}: {error}",
                        path.display()
                    );
                    continue;
                }
            };
            let mut record: OperationRecord = match serde_json::from_slice(&raw) {
                Ok(record) => record,
                Err(error) => {
                    tracing::warn!(
                        "skipping unparseable operation journal {}: {error}",
                        path.display()
                    );
                    continue;
                }
            };
            if !matches!(
                record.status,
                OperationStatus::Planned | OperationStatus::Queued | OperationStatus::Running
            ) {
                continue;
            }
            record.fail(reason);
            persist_record(&root, &record, Durability::Required)?;
            closed.push(record.id);
        }
    }
    Ok(closed)
}

/// How many terminal journal records are kept.
///
/// The journal is the audit trail of what the daemon did and why, so it is worth
/// keeping. It is also one file per lifecycle operation, and a host that starts and
/// stops workspaces for months accumulates them without bound. Terminal records are
/// therefore trimmed to the newest [`JOURNAL_TERMINAL_LIMIT`]. A record that is not
/// terminal is never removed, because recovery reads those.
///
/// The trim runs at daemon startup rather than on the write path, so no lifecycle
/// operation pays for it, and it returns without reading anything when the journal
/// is already inside the limit, which is the usual case.
pub(crate) const JOURNAL_TERMINAL_LIMIT: usize = 1000;

/// Trim terminal records beyond the retention limit, keeping the newest.
///
/// Returns how many were removed, so the caller can say what it did rather than
/// deleting part of the audit trail silently. A record that cannot be read is left
/// in place: doctor reports it, and removing a file this function does not
/// understand is not its job.
pub fn prune_terminal_records(state_dir: &Path) -> Result<usize> {
    let mut removed = 0;
    for root in crate::project::operation_roots(state_dir)? {
        removed += prune_root(&root)?;
    }
    Ok(removed)
}

fn prune_root(root: &Path) -> Result<usize> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read operation journal {}", root.display()))
        }
    };
    let mut terminal: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(record) = serde_json::from_slice::<OperationRecord>(&raw) else {
            continue;
        };
        if matches!(
            record.status,
            OperationStatus::Planned | OperationStatus::Queued | OperationStatus::Running
        ) {
            continue;
        }
        terminal.push((record.updated_at, path));
    }
    if terminal.len() <= JOURNAL_TERMINAL_LIMIT {
        return Ok(0);
    }
    terminal.sort_by(|left, right| right.0.cmp(&left.0));
    let mut removed = 0;
    for (_, path) in terminal.into_iter().skip(JOURNAL_TERMINAL_LIMIT) {
        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to remove journal record {}", path.display()))
            }
        }
    }
    Ok(removed)
}

pub fn list(state_dir: &Path, limit: usize) -> Result<Vec<OperationRecord>> {
    let root = crate::project::operations_dir(state_dir, &crate::project::current());
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read operation journal {}", root.display()))
        }
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(record) = serde_json::from_slice::<OperationRecord>(&raw) else {
            continue;
        };
        records.push(record);
    }
    // Millisecond timestamps can tie; fall back to started_at and then id so
    // the order does not depend on the order read_dir returned the files.
    records.sort_by(|left, right| {
        right
            .updated_at
            .cmp(&left.updated_at)
            .then_with(|| right.started_at.cmp(&left.started_at))
            .then_with(|| right.id.cmp(&left.id))
    });
    records.truncate(limit);
    Ok(records)
}

pub fn load(state_dir: &Path, id: &str) -> Result<OperationRecord> {
    let path = crate::project::operations_dir(state_dir, &crate::project::current())
        .join(format!("{id}.json"));
    let data = fs::read(&path)
        .with_context(|| format!("failed to read operation journal {}", path.display()))?;
    serde_json::from_slice(&data)
        .with_context(|| format!("failed to parse operation journal {}", path.display()))
}

/// The most recently updated operation record, when any exists.
///
/// This is what an operator wants first when a lifecycle command behaved
/// unexpectedly: the last thing the daemon did, and whether it finished. The
/// record is chosen by its update time rather than by file name, because the file
/// name is a UUID and carries no ordering.
/// Attach the client-visible result or error code to a journal record.
///
/// The dispatch layer writes the record while the work runs; the API layer knows
/// the envelope that was actually returned. This updates the record once that is
/// known, and does nothing when the action did not create a journal record.
pub fn record_outcome(
    state_dir: &Path,
    project: &str,
    id: &str,
    result: Option<serde_json::Value>,
    error_code: Option<&str>,
) -> Result<()> {
    let root = crate::project::operations_dir(state_dir, project);
    let path = root.join(format!("{id}.json"));
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read operation journal {}", path.display()))
        }
    };
    let mut record: OperationRecord = serde_json::from_slice(&data)
        .with_context(|| format!("failed to parse operation journal {}", path.display()))?;
    record.result = result;
    record.error_code = error_code.map(str::to_string);
    // Best-effort: the terminal status was already persisted durably by the
    // journal itself; this second write only attaches the client-visible
    // outcome payload. Losing it in a crash degrades the audit detail, never
    // the recorded outcome state — and skipping its fsync saves a full disk
    // round trip on every mutating request.
    persist_record(&root, &record, Durability::BestEffort)
}

/// Record a mutation that has been accepted but has not started its work yet.
pub fn queue_record(
    state_dir: &Path,
    project: &str,
    id: &str,
    kind: &str,
    target: &str,
    actor_uid: u32,
) -> Result<OperationRecord> {
    let root = crate::project::operations_dir(state_dir, project);
    fs::create_dir_all(&root)
        .with_context(|| format!("failed to create operation journal {}", root.display()))?;
    let mut record = OperationRecord::new(kind, target);
    record.id = id.to_string();
    record.project = project.to_string();
    record.actor_uid = actor_uid;
    record.status = OperationStatus::Queued;
    record.phase = "queued".to_string();
    persist_record(&root, &record, Durability::Required)?;
    Ok(record)
}

/// Write the terminal outcome for work that has no lifecycle journal.
///
/// Lifecycle operations persist their own terminal record. Other mutations rely
/// on this after their background work completes, and a record that is already
/// terminal keeps the status the lifecycle code chose.
pub fn finish_record(
    state_dir: &Path,
    project: &str,
    id: &str,
    error: Option<(&str, &str)>,
    result: Option<serde_json::Value>,
) -> Result<()> {
    let root = crate::project::operations_dir(state_dir, project);
    let path = root.join(format!("{id}.json"));
    let data = fs::read(&path)
        .with_context(|| format!("failed to read operation journal {}", path.display()))?;
    let mut record: OperationRecord = serde_json::from_slice(&data)
        .with_context(|| format!("failed to parse operation journal {}", path.display()))?;
    if !record.status.is_terminal() {
        match &error {
            Some((_, message)) => record.fail(*message),
            None => record.succeed(),
        }
    }
    record.result = result;
    record.error_code = error.map(|(code, _)| code.to_string());
    persist_record(&root, &record, Durability::Required)
}

/// Record that a cancellation request was accepted while the work continues.
pub fn mark_cancelling(state_dir: &Path, id: &str) -> Result<()> {
    let mut record = load(state_dir, id)?;
    if record.status.is_terminal() || record.phase == "cancelling" {
        return Ok(());
    }
    record.phase("cancelling");
    persist_record(
        &crate::project::operations_dir(state_dir, &crate::project::current()),
        &record,
        Durability::BestEffort,
    )
}

/// Close a record whose work is no longer running.
pub fn cancel_record(state_dir: &Path, id: &str, reason: &str) -> Result<OperationRecord> {
    let mut record = load(state_dir, id)?;
    if record.status.is_terminal() {
        return Ok(record);
    }
    record.cancel(reason);
    persist_record(
        &crate::project::operations_dir(state_dir, &crate::project::current()),
        &record,
        Durability::Required,
    )?;
    Ok(record)
}

pub fn latest(state_dir: &Path) -> Result<Option<OperationRecord>> {
    latest_in(state_dir, None)
}

pub fn latest_for(state_dir: &Path, project: &str) -> Result<Option<OperationRecord>> {
    latest_in(state_dir, Some(project))
}

fn latest_in(state_dir: &Path, project: Option<&str>) -> Result<Option<OperationRecord>> {
    let root = project
        .map(|project| crate::project::operations_dir(state_dir, project))
        .unwrap_or_else(|| crate::project::operations_dir(state_dir, &crate::project::current()));
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read operation journal {}", root.display()))
        }
    };

    let mut latest: Option<OperationRecord> = None;
    for entry in entries.flatten() {
        if entry
            .path()
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
        {
            continue;
        }
        // A malformed record is a separate finding that doctor reports; it is not
        // a reason to fail the whole lookup.
        let Ok(raw) = fs::read(entry.path()) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<OperationRecord>(&raw) else {
            continue;
        };
        if project.is_some_and(|project| record.project != project) {
            continue;
        }
        // Millisecond timestamps can tie when two operations finish inside
        // the same millisecond. Fall back to started_at and then id so the
        // answer is the same whichever order read_dir returns the files in,
        // rather than whichever record happened to be scanned first.
        let newer = latest.as_ref().is_none_or(|current| {
            (
                record.updated_at.as_str(),
                record.started_at.as_str(),
                record.id.as_str(),
            ) > (
                current.updated_at.as_str(),
                current.started_at.as_str(),
                current.id.as_str(),
            )
        });
        if newer {
            latest = Some(record);
        }
    }
    Ok(latest)
}
