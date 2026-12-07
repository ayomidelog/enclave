use super::*;

#[test]
fn refused_insertions_fail_closed_with_capacity() {
    let refused = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        false,
    );
    let response = ask(&refused, 0x100a, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2);
    let record = next_record(&refused);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.reason, Reason::Capacity);
    assert_eq!(record.rule_id.as_deref(), Some("npm"));
}

#[test]
fn silent_daemons_time_out_closed() {
    let (client, _silent) = UnixStream::pair().expect("socketpair");
    let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
    let inserts = InsertClient::new(Arc::new(Mutex::new(client)), pending);
    let admitted = inserts.request(
        WORKSPACE.parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
    );
    assert!(!admitted);
}
