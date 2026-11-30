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
