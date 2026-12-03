use super::*;

#[test]
fn the_hash_chain_detects_tampering() {
    let state = std::env::temp_dir().join(format!("enclave-audit-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    log.append(NewEntry {
        actor_uid: 0,
        action: "workspace.start",
        target: "s/w",
        operation_id: Some("op-1"),
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("append");
    log.append(NewEntry {
        actor_uid: 0,
        action: "workspace.stop",
        target: "s/w",
        operation_id: Some("op-2"),
        result: "failed",
        error_code: Some("INTERNAL"),
        ..Default::default()
    })
    .expect("append");
    assert!(
        log.verify(crate::project::DEFAULT_PROJECT)
            .expect("verify")
            .ok
    );

    let path = state.join("audit.log");
    let mut raw = fs::read_to_string(&path).expect("read");
    raw = raw.replace("\"succeeded\"", "\"failed\"");
    fs::write(&path, raw).expect("write");
    let result = log.verify(crate::project::DEFAULT_PROJECT).expect("verify");
    assert!(!result.ok);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn project_audit_chains_are_separate() {
    let state =
        std::env::temp_dir().join(format!("enclave-audit-project-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");

    log.append(NewEntry {
        actor_uid: 0,
        action: "sandbox.list",
        target: "-",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("default append");
    let alpha_scope = crate::project::ProjectScope::enter(Some("alpha"));
    log.append(NewEntry {
        actor_uid: 1,
        action: "workspace.start",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("alpha append");
    drop(alpha_scope);
    let beta_scope = crate::project::ProjectScope::enter(Some("beta"));
    log.append(NewEntry {
        actor_uid: 2,
        action: "workspace.stop",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("beta append");
    drop(beta_scope);

    assert_eq!(
        log.list(None, None, None, None, crate::project::DEFAULT_PROJECT)
            .expect("default list")
            .len(),
        1
    );
    assert_eq!(
        log.list(None, None, None, None, "alpha")
            .expect("alpha list")
            .len(),
        1
    );
    assert_eq!(
        log.list(None, None, None, None, "beta")
            .expect("beta list")
            .len(),
        1
    );
    assert!(
        log.verify(crate::project::DEFAULT_PROJECT)
            .expect("default verify")
            .ok
    );
    assert!(log.verify("alpha").expect("alpha verify").ok);
    assert!(log.verify("beta").expect("beta verify").ok);

    let alpha_path = state
        .join("projects")
        .join("alpha")
        .join("audit")
        .join("audit.log");
    let raw = fs::read_to_string(&alpha_path).expect("read alpha log");
    fs::write(&alpha_path, raw.replace("\"succeeded\"", "\"failed\"")).expect("tamper alpha");
    assert!(!log.verify("alpha").expect("alpha verify").ok);
    assert!(
        log.verify(crate::project::DEFAULT_PROJECT)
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
    log.append(NewEntry {
        actor_uid: 1,
        action: "workspace.start",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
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
    log.append(NewEntry {
        actor_uid: 2,
        action: "workspace.stop",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("alpha append after migration");
    drop(alpha);

    assert!(project_path.is_file());
    assert!(!legacy.join("alpha.log").exists());
    let entries = log
        .list(None, None, None, None, "alpha")
        .expect("alpha list");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].seq, 2);
    assert!(log.verify("alpha").expect("alpha verify").ok);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn audit_lists_can_filter_by_actor() {
    let state = std::env::temp_dir().join(format!("enclave-audit-actor-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    log.append(NewEntry {
        actor_uid: 11,
        action: "workspace.start",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("first");
    log.append(NewEntry {
        actor_uid: 22,
        action: "workspace.stop",
        target: "s/w",
        operation_id: None,
        result: "succeeded",
        error_code: None,
        ..Default::default()
    })
    .expect("second");

    let entries = log
        .list(None, None, Some(11), None, crate::project::DEFAULT_PROJECT)
        .expect("filtered list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].actor_uid, 11);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn audit_lists_can_filter_by_operation_id() {
    let state =
        std::env::temp_dir().join(format!("enclave-audit-operation-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open(&state).expect("open");
    for (action, operation_id) in [
        ("workspace.start", Some("op-1")),
        ("workspace.stop", Some("op-2")),
        ("audit.rotate", None),
    ] {
        log.append(NewEntry {
            actor_uid: 3,
            action,
            target: "s/w",
            operation_id,
            result: "succeeded",
            ..Default::default()
        })
        .expect("append");
    }

    let entries = log
        .list(
            None,
            None,
            None,
            Some("op-2"),
            crate::project::DEFAULT_PROJECT,
        )
        .expect("filtered list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "workspace.stop");
    let entries = log
        .list(None, None, None, None, crate::project::DEFAULT_PROJECT)
        .expect("unfiltered list");
    assert_eq!(entries.len(), 3);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn rotation_links_segments_and_enforces_retention() {
    let state = std::env::temp_dir().join(format!("enclave-audit-rotate-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&state).expect("state");
    let log = AuditLog::open_with(
        &state,
        Rotation {
            max_bytes: 1,
            retain_files: 2,
        },
    )
    .expect("open");
    for _ in 0..6 {
        log.append(NewEntry {
            actor_uid: 7,
            action: "workspace.start",
            target: "s/w",
            result: "succeeded",
            ..Default::default()
        })
        .expect("append");
    }

    let mut segments = Vec::new();
    for entry in fs::read_dir(&state).expect("read state dir").flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.starts_with("audit-") && name.ends_with(".log"))
        {
            segments.push(name);
        }
    }
    segments.sort();
    assert_eq!(segments.len(), 2);

    let active = fs::read_to_string(state.join("audit.log")).expect("read active log");
    let active_lines: Vec<&str> = active.lines().collect();
    assert_eq!(active_lines.len(), 1);
    let link: AuditEntry = serde_json::from_str(active_lines[0]).expect("parse link");
    assert_eq!(link.action, "audit.rotate");
    assert_eq!(link.actor_uid, 7);
    assert_eq!(
        link.target,
        segments[1].to_str().expect("segment name").to_string()
    );

    let report = log.verify(crate::project::DEFAULT_PROJECT).expect("verify");
    assert!(report.ok);
    assert_eq!(report.entries, 5);
    let entries = log
        .list(None, None, None, None, crate::project::DEFAULT_PROJECT)
        .expect("list");
    assert_eq!(entries.len(), 5);
    assert!(entries
        .windows(2)
        .all(|pair| pair[1].seq == pair[0].seq + 1));

    drop(log);
    let log = AuditLog::open_with(
        &state,
        Rotation {
            max_bytes: u64::MAX,
            retain_files: 2,
        },
    )
    .expect("reopen");
    log.append(NewEntry {
        actor_uid: 7,
        action: "workspace.stop",
        target: "s/w",
        result: "succeeded",
        ..Default::default()
    })
    .expect("append after reopen");
    let report = log
        .verify(crate::project::DEFAULT_PROJECT)
        .expect("verify after reopen");
    assert!(report.ok);
    assert_eq!(report.entries, 6);
    let _ = fs::remove_dir_all(state);
}
