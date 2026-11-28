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
    assert!(verify(&state).expect("verify").ok);

    let path = state.join("audit.log");
    let mut raw = fs::read_to_string(&path).expect("read");
    raw = raw.replace("\"succeeded\"", "\"failed\"");
    fs::write(&path, raw).expect("write");
    let result = verify(&state).expect("verify");
    assert!(!result.ok);
    let _ = fs::remove_dir_all(state);
}
