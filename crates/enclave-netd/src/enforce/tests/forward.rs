use super::*;

#[test]
fn answer_time_reattributes_to_the_decider() {
    // Both rules grant the name provisionally through unknown
    // CIDRs; "wide" wins the query-time tie by document order.
    // The 8.x answer only the second rule covers, so the record
    // must name it, not the provisional granter.
    let split = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![
                allow_cidrs("wide", &["a.test"], &["10.0.0.0/8"]),
                allow_cidrs("narrow", &["b.test"], &["8.0.0.0/8"]),
            ],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
    );
    let response = ask(&split, 0x1011, b"\x01x\x04test\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&split);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("narrow"));
}

#[test]
fn allowed_names_forward_insert_and_relay() {
    let harness = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&harness, 0x1001, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(&response[0..2], &[0x10, 0x01]);
    assert_eq!(response[3] & 0x0f, 0);
    harness
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    match harness
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs {
            name,
            rule,
            addrs,
            ttl_secs,
            ..
        } => {
            assert_eq!(name, "registry.npmjs.org");
            assert_eq!(rule.as_deref(), Some("npm"));
            assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
            assert_eq!(ttl_secs, 310);
        }
        other => panic!("expected insert, got {other:?}"),
    }
    let record = next_record(&harness);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("npm"));
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
    assert_eq!(record.policy_generation, Some(1));
}

#[test]
fn provisional_allows_collapse_when_no_rule_covers_the_answer() {
    // Mixed rule: the name leg misses and the CIDR leg is Unknown at
    // T2, so the name decision forwards provisionally...
    let mut rule = allow_rule("web", &["svc.test"]);
    rule.cidrs = vec!["10.200.0.0/24".to_string()];
    let denied = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![rule],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
    );
    let response = ask(&denied, 0x2001, b"\x04evil\x07invalid\x00", 1).expect("answered");
    // ...the forward completes the knowledge (upstream sees it)...
    denied
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    // ...and the public answer collapses to NXDOMAIN with no insert.
    assert_eq!(response[3] & 0x0f, 3);
    assert!(denied.daemon.requests.try_recv().is_err());
    let record = next_record(&denied);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("default"));

    // An in-rule answer stands: relayed and inserted.
    let mut rule = allow_rule("web", &["svc.test"]);
    rule.cidrs = vec!["10.200.0.0/24".to_string()];
    let allowed = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![rule],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([10, 200, 0, 10], 300)],
        true,
    );
    let response = ask(&allowed, 0x2002, b"\x03svc\x04test\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    match allowed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs {
            name, rule, addrs, ..
        } => {
            assert_eq!(name, "svc.test");
            assert_eq!(rule.as_deref(), Some("web"));
            assert_eq!(addrs, vec!["10.200.0.10".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected insert, got {other:?}"),
    }
}

#[test]
fn default_allowed_names_insert_without_a_rule() {
    let open = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&open, 0x1011, b"\x07example\x03com\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    match open
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs { rule, .. } => assert_eq!(rule, None),
        other => panic!("expected insert, got {other:?}"),
    }
}
