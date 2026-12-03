use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::*;

fn state(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-idempotency-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&path).expect("state");
    path
}

#[test]
fn the_same_key_is_independent_per_project() {
    let state = state("projects");
    let calls = AtomicUsize::new(0);
    let run = || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok((200, json!({ "ok": true })))
    };
    for project in ["one", "two"] {
        let outcome = execute(
            &state,
            &Request {
                uid: 0,
                project,
                method: "POST",
                path: "/v1/sandboxes/test/start",
                key: "shared-key",
                fingerprint: &fingerprint(project, "POST", "/v1/sandboxes/test/start", b"{}"),
            },
            run,
        )
        .expect("execute");
        assert!(!outcome.replayed);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let replay = execute(
        &state,
        &Request {
            uid: 0,
            project: "one",
            method: "POST",
            path: "/v1/sandboxes/test/start",
            key: "shared-key",
            fingerprint: &fingerprint("one", "POST", "/v1/sandboxes/test/start", b"{}"),
        },
        || panic!("a matching project must replay"),
    )
    .expect("replay");
    assert!(replay.replayed);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn an_expired_record_is_replaced() {
    let state = state("expiry");
    let file = record_path(
        &state,
        0,
        "default",
        "POST",
        "/v1/sandboxes/test/start",
        "expired-key",
    );
    fs::create_dir_all(file.parent().expect("parent")).expect("idempotency dir");
    let expired = Record {
        fingerprint: "old".to_string(),
        method: "POST".to_string(),
        path: "/v1/sandboxes/test/start".to_string(),
        project: "default".to_string(),
        created_at: 1,
        status: 200,
        body: json!({ "old": true }),
    };
    fs::write(&file, serde_json::to_vec(&expired).expect("encode")).expect("record");

    let outcome = execute(
        &state,
        &Request {
            uid: 0,
            project: "default",
            method: "POST",
            path: "/v1/sandboxes/test/start",
            key: "expired-key",
            fingerprint: "new",
        },
        || Ok((200, json!({ "new": true }))),
    )
    .expect("execute");
    assert!(!outcome.replayed);
    assert_eq!(outcome.body, json!({ "new": true }));
    let stored: Record = serde_json::from_slice(&fs::read(&file).expect("record")).expect("decode");
    assert!(stored.created_at > 1);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn a_replay_waits_on_the_in_flight_request_and_replays_it() {
    let state = state("join");
    let fingerprint = fingerprint("default", "PUT", "/v1/sandboxes/demo", b"{}");
    let calls = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            execute(
                &state,
                &Request {
                    uid: 0,
                    project: "default",
                    method: "PUT",
                    path: "/v1/sandboxes/demo",
                    key: "join-key",
                    fingerprint: &fingerprint,
                },
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    Ok((200, json!({ "created": true })))
                },
            )
            .expect("first")
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let replay = execute(
            &state,
            &Request {
                uid: 0,
                project: "default",
                method: "PUT",
                path: "/v1/sandboxes/demo",
                key: "join-key",
                fingerprint: &fingerprint,
            },
            || Ok((200, json!({ "created": false }))),
        )
        .expect("replay");
        let original = first.join().expect("join");
        assert!(!original.replayed);
        assert!(replay.replayed);
        assert_eq!(replay.body, original.body);
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn a_join_timeout_reports_in_progress_with_a_retry_hint() {
    let error = in_flight("join-key");
    assert_eq!(error.code, ErrorCode::OperationInProgress);
    assert!(error.retryable);
    assert_eq!(error.retry_after_ms, Some(JOIN_RETRY_AFTER_MS));
}
