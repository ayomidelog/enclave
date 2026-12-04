use super::*;

fn entry(seq: u64, action: &str, client: Option<&str>) -> AuditEntry {
    AuditEntry {
        seq,
        ts: format!("2026-01-01T00:00:{seq:02}Z"),
        actor_uid: 0,
        actor_gid: None,
        project: "default".to_string(),
        action: action.to_string(),
        target: "-".to_string(),
        operation_id: None,
        client: client.map(str::to_string),
        connection: None,
        result: "succeeded".to_string(),
        error_code: None,
        details: None,
        prev_hash: String::new(),
        hash: String::new(),
    }
}

#[test]
fn entries_without_a_client_are_grouped_by_action() {
    let entries = vec![
        entry(1, "workspace.exec", None),
        entry(2, "workspace.exec", Some("")),
        entry(3, "workspace.exec", Some("enclave/3.0.0")),
        entry(4, "sandbox.list", None),
        entry(5, "workspace.exec", None),
    ];
    let report = check_entries(&entries);
    assert_eq!(report.entries_scanned, 5);
    assert_eq!(report.findings.len(), 2);
    let exec = report
        .findings
        .iter()
        .find(|finding| finding.action == "workspace.exec")
        .expect("exec finding");
    assert_eq!(exec.kind, "pre-v1-transport");
    assert_eq!(exec.count, 3);
    assert_eq!(exec.last_seq, 5);
    assert!(exec.advice.contains("v1 HTTP API"));
    let list = report
        .findings
        .iter()
        .find(|finding| finding.action == "sandbox.list")
        .expect("list finding");
    assert_eq!(list.count, 1);
    assert!(!report.clean());
}

#[test]
fn identified_entries_are_clean() {
    let entries = vec![
        entry(1, "workspace.exec", Some("enclave/3.0.0")),
        entry(2, "sandbox.list", Some("enclave-sdk-ts/3.0.0")),
    ];
    let report = check_entries(&entries);
    assert!(report.clean());
    assert!(report.findings.is_empty());
}

#[test]
fn an_empty_chain_is_clean() {
    let report = check_entries(&[]);
    assert!(report.clean());
    assert_eq!(report.entries_scanned, 0);
}
