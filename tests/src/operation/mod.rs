//! Tests for the operation journal.
//!
//! A journal record is written before its operation starts and closed when it finishes,
//! so the fixtures here build records directly rather than by running an operation.

use super::*;
use serde_json;
use std::fs;

/// Write one journal record directly, so a retention test can build a journal far
/// larger than the limit without paying a durable write for each record.
fn write_record(root: &std::path::Path, id: &str, status: OperationStatus, updated_at: &str) {
    let record = OperationRecord {
        id: id.to_string(),
        kind: "workspace.start".to_string(),
        target: "sb/ws".to_string(),
        status,
        phase: "complete".to_string(),
        started_at: updated_at.to_string(),
        updated_at: updated_at.to_string(),
        error: None,
        error_code: None,
        result: None,
        actor_uid: 0,
        project: "default".to_string(),
        phases: Vec::new(),
    };
    fs::create_dir_all(root).expect("create journal directory");
    fs::write(
        root.join(format!("{id}.json")),
        serde_json::to_vec(&record).expect("encode record"),
    )
    .expect("write record");
}

fn retention_state(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "enclave-operation-retention-{}-{label}",
        uuid::Uuid::new_v4()
    ))
}

mod cancel;
mod latest;
mod record;
mod retention;

#[test]
fn an_outcome_is_attached_to_the_journal() {
    let state = retention_state("outcome");
    let _scope = crate::project::ProjectScope::enter(Some(crate::project::DEFAULT_PROJECT));
    let journal = Journal::begin(&state, "workspace.start", "sb/ws").expect("journal");
    let id = journal.id().to_string();
    journal.succeed().expect("succeed");
    record_outcome(
        &state,
        crate::project::DEFAULT_PROJECT,
        &id,
        Some(serde_json::json!({ "ok": true })),
        None,
    )
    .expect("outcome");
    let record = load(&state, &id).expect("load");
    assert_eq!(record.result, Some(serde_json::json!({ "ok": true })));
    assert_eq!(record.error_code, None);

    record_outcome(
        &state,
        crate::project::DEFAULT_PROJECT,
        &id,
        None,
        Some("WORKSPACE_NOT_FOUND"),
    )
    .expect("error outcome");
    let record = load(&state, &id).expect("load");
    assert_eq!(record.error_code.as_deref(), Some("WORKSPACE_NOT_FOUND"));
    let _ = fs::remove_dir_all(state);
}
