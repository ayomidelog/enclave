use super::*;

#[test]
fn the_hash_chain_detects_tampering() {
    let state = std::env::temp_dir().join(format!("enclave-audit-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    log.append(0, "workspace.start", "s/w", Some("op-1"), "succeeded", None)
        .expect("append");
    log.append(
        0,
        "workspace.stop",
        "s/w",
        Some("op-2"),
        "failed",
        Some("INTERNAL"),
    )
    .expect("append");
    assert!(
        verify(&state, crate::project::DEFAULT_PROJECT)
            .expect("verify")
            .ok
    );

    let path = state.join("audit.log");
    let mut raw = fs::read_to_string(&path).expect("read");
    raw = raw.replace("\"succeeded\"", "\"failed\"");
    fs::write(&path, raw).expect("write");
    let result = verify(&state, crate::project::DEFAULT_PROJECT).expect("verify");
    assert!(!result.ok);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn project_audit_chains_are_separate() {
    let state =
        std::env::temp_dir().join(format!("enclave-audit-project-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");

    log.append(0, "sandbox.list", "-", None, "succeeded", None)
        .expect("default append");
    let alpha_scope = crate::project::ProjectScope::enter(Some("alpha"));
    log.append(1, "workspace.start", "s/w", None, "succeeded", None)
        .expect("alpha append");
    drop(alpha_scope);
    let beta_scope = crate::project::ProjectScope::enter(Some("beta"));
    log.append(2, "workspace.stop", "s/w", None, "succeeded", None)
        .expect("beta append");
    drop(beta_scope);

    assert_eq!(
        list(&state, None, None, None, crate::project::DEFAULT_PROJECT)
            .expect("default list")
            .len(),
        1
    );
    assert_eq!(
        list(&state, None, None, None, "alpha")
            .expect("alpha list")
            .len(),
        1
    );
    assert_eq!(
        list(&state, None, None, None, "beta")
            .expect("beta list")
            .len(),
        1
    );
    assert!(
        verify(&state, crate::project::DEFAULT_PROJECT)
            .expect("default verify")
            .ok
    );
    assert!(verify(&state, "alpha").expect("alpha verify").ok);
    assert!(verify(&state, "beta").expect("beta verify").ok);

    let alpha_path = state
        .join("projects")
        .join("alpha")
        .join("audit")
        .join("audit.log");
    let raw = fs::read_to_string(&alpha_path).expect("read alpha log");
    fs::write(&alpha_path, raw.replace("\"succeeded\"", "\"failed\"")).expect("tamper alpha");
    assert!(!verify(&state, "alpha").expect("alpha verify").ok);
    assert!(
        verify(&state, crate::project::DEFAULT_PROJECT)
            .expect("default verify")
            .ok
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn legacy_project_chains_move_under_the_project_root() {
    let state = std::env::temp_dir().join(format!("enclave-audit-move-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    let alpha = crate::project::ProjectScope::enter(Some("alpha"));
    log.append(1, "workspace.start", "s/w", None, "succeeded", None)
        .expect("alpha append");
    drop(alpha);

    let project_path = state
        .join("projects")
        .join("alpha")
        .join("audit")
        .join("audit.log");
    let legacy = state.join("project-audit");
    fs::create_dir_all(&legacy).expect("legacy dir");
    fs::rename(&project_path, legacy.join("alpha.log")).expect("move to legacy layout");

    let log = AuditLog::open(&state).expect("reopen");
    let alpha = crate::project::ProjectScope::enter(Some("alpha"));
    log.append(2, "workspace.stop", "s/w", None, "succeeded", None)
        .expect("alpha append after migration");
    drop(alpha);

    assert!(project_path.is_file());
    assert!(!legacy.join("alpha.log").exists());
    let entries = list(&state, None, None, None, "alpha").expect("alpha list");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].seq, 2);
    assert!(verify(&state, "alpha").expect("alpha verify").ok);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn audit_lists_can_filter_by_actor() {
    let state = std::env::temp_dir().join(format!("enclave-audit-actor-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    log.append(11, "workspace.start", "s/w", None, "succeeded", None)
        .expect("first");
    log.append(22, "workspace.stop", "s/w", None, "succeeded", None)
        .expect("second");

    let entries = list(
        &state,
        None,
        None,
        Some(11),
        crate::project::DEFAULT_PROJECT,
    )
    .expect("filtered list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].actor_uid, 11);
    let _ = fs::remove_dir_all(state);
}
