use super::*;

#[test]
fn aaaa_suppression_answers_empty_without_v6_egress() {
    let suppressed = harness(allowlist_bundle(), 1, Vec::new(), true);
    let response =
        ask(&suppressed, 0x100c, b"\x08registry\x05npmjs\x03org\x00", 28).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert!(suppressed.upstream_queries.try_recv().is_err());
    let record = next_record(&suppressed);
    assert_eq!(record.verdict, RecordVerdict::Allow);
}

#[test]
fn v6_answers_filter_without_egress_and_insert_with_it() {
    let name = b"\x08registry\x05npmjs\x03org\x00";
    let aaaa = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07,
    ];
    let answers = vec![
        a_answer([93, 184, 216, 34], 300),
        rr(&[0xc0, 0x0c], dns_wire::RTYPE_AAAA, 300, &aaaa),
    ];
    // Without egress only v4 reaches the record and the insertion.
    let gated = harness(allowlist_bundle(), 1, answers.clone(), true);
    let response = ask(&gated, 0x1010, name, 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&gated);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
    match gated
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert")
    {
        NetdToDaemon::InsertAddrs { addrs, .. } => {
            assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected InsertAddrs, got {other:?}"),
    }
    // With egress both families insert.
    let mut dual = harness(allowlist_bundle(), 1, answers, true);
    dual.policy = workspace_policy_v6(allowlist_bundle(), 1);
    let response = ask(&dual, 0x1011, name, 28).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&dual);
    assert_eq!(
        record.answers,
        vec!["93.184.216.34".to_string(), "2001:db8::7".to_string(),]
    );
    match dual
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert")
    {
        NetdToDaemon::InsertAddrs { addrs, .. } => {
            assert_eq!(
                addrs,
                vec![
                    "93.184.216.34".parse::<IpAddr>().unwrap(),
                    "2001:db8::7".parse::<IpAddr>().unwrap(),
                ]
            );
        }
        other => panic!("expected InsertAddrs, got {other:?}"),
    }
}
