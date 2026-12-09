//! Which record a status report names as the last operation.

use super::*;

/// The latest operation is the one an operator wants first, and it has to be
/// found by update time because the file name is a UUID with no ordering.
#[test]
fn the_latest_operation_is_the_most_recently_updated_one() {
    let state =
        std::env::temp_dir().join(format!("enclave-operation-latest-{}", uuid::Uuid::new_v4()));
    assert!(latest(&state).expect("no journal directory yet").is_none());

    let first = Journal::begin(&state, "workspace.start", "sb/one").expect("begin first");
    let first_id = first.id().to_string();
    let first = first.succeed().expect("finish first");

    // Backdate the first record. Journal timestamps have millisecond
    // resolution, and on a fast runner both operations can finish inside
    // the same millisecond; the ordering under test must not depend on
    // the filesystem returning the records in creation order.
    let first_path = state.join("operations").join(format!("{first_id}.json"));
    let mut raw: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&first_path).expect("read first record"))
            .expect("parse first record");
    raw["updated_at"] = serde_json::json!("2000-01-01T00:00:00.000Z");
    fs::write(&first_path, raw.to_string()).expect("backdate first record");

    let second = Journal::begin(&state, "workspace.stop", "sb/two").expect("begin second");
    let second_id = second.id().to_string();
    let second = second.fail("veth still exists").expect("fail second");

    let latest = latest(&state).expect("read latest").expect("a record");
    assert_eq!(latest.id, second_id);
    assert_eq!(latest.status, OperationStatus::Failed);
    assert_eq!(latest.error.as_deref(), Some("veth still exists"));
    assert_ne!(latest.id, first_id);
    assert!(first.updated_at <= second.updated_at);

    fs::remove_dir_all(state).expect("remove journal fixture");
}

/// A malformed record is doctor's finding to report, not a reason for the lookup
/// to fail and hide the good records beside it.
#[test]
fn the_latest_operation_ignores_malformed_records() {
    let state = std::env::temp_dir().join(format!(
        "enclave-operation-malformed-{}",
        uuid::Uuid::new_v4()
    ));
    let journal = Journal::begin(&state, "sandbox.stop", "sb").expect("begin journal");
    let id = journal.id().to_string();
    journal.succeed().expect("finish journal");

    fs::write(state.join("operations").join("broken.json"), b"{ not json")
        .expect("write malformed record");

    let latest = latest(&state).expect("read latest").expect("a record");
    assert_eq!(latest.id, id);

    fs::remove_dir_all(state).expect("remove journal fixture");
}

#[test]
fn a_project_reads_only_its_own_latest_operation() {
    let state = std::env::temp_dir().join(format!(
        "enclave-operation-project-latest-{}",
        uuid::Uuid::new_v4()
    ));
    let alpha_scope = crate::project::ProjectScope::enter(Some("alpha"));
    let alpha = Journal::begin(&state, "workspace.start", "sb/alpha").expect("alpha journal");
    let alpha_id = alpha.id().to_string();
    alpha.succeed().expect("finish alpha journal");
    drop(alpha_scope);

    let default = Journal::begin(&state, "workspace.start", "sb/default").expect("default journal");
    default.succeed().expect("finish default journal");

    let alpha_latest = latest_for(&state, "alpha")
        .expect("read alpha latest")
        .expect("alpha record");
    assert_eq!(alpha_latest.id, alpha_id);
    assert_eq!(alpha_latest.project, "alpha");

    fs::remove_dir_all(state).expect("remove journal fixture");
}
