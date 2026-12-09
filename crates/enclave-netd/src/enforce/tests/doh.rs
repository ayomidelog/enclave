use super::*;

#[test]
fn doh_endpoint_answers_emit_policy_and_feed_insertions() {
    // An allowed DoH endpoint emits the policy insertion plus a
    // DoH feed insertion; the answer relays when both admit.
    let bundle = doh_bundle();
    let mut fed = harness(bundle.clone(), 1, vec![a_answer([8, 8, 8, 8], 300)], true);
    install_doh(&fed);
    fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
    let response = ask(&fed, 0x2022, b"\x03dns\x06google\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let first = fed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("policy insert");
    assert!(matches!(first, NetdToDaemon::InsertAddrs { .. }));
    let second = fed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("doh insert");
    match second {
        NetdToDaemon::InsertDoh { name, addrs, .. } => {
            assert_eq!(name, "dns.google");
            assert_eq!(addrs, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected InsertDoh, got {other:?}"),
    }
}

#[test]
fn refused_doh_feed_fails_the_answer_closed() {
    // The policy admits but the doh feed refuses: the endpoint's
    // addresses missed the doh sets, so the answer must not relay
    // them into a bypass.
    let bundle = doh_bundle();
    let mut fed = harness_split(
        bundle.clone(),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
        false,
    );
    install_doh(&fed);
    fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
    let response = ask(&fed, 0x2023, b"\x03dns\x06google\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2, "SERVFAIL, not a bypass");
    let record = next_record(&fed);
    assert_eq!(record.rule_id.as_deref(), Some("doh-feed"));
}
