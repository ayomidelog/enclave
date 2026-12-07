use super::*;

#[test]
fn denied_names_answer_nxdomain_without_upstreaming() {
    let harness = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&harness, 0x1002, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    assert!(harness.daemon.requests.try_recv().is_err());
    assert!(harness.upstream_queries.try_recv().is_err());
    let record = next_record(&harness);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("default"));
    assert!(record.answers.is_empty());
}

#[test]
fn on_deny_refused_and_sinkhole_shape_answers() {
    let refused_dns = DnsPolicy {
        on_deny: OnDeny::Refused,
        ..DnsPolicy::default()
    };
    let refused = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), refused_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&refused, 0x1003, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 5);

    let sink_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: Some("192.0.2.1".parse().unwrap()),
        ..DnsPolicy::default()
    };
    let sink = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), sink_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&sink, 0x1004, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("sink parses");
    assert_eq!(records[0].rdata, vec![192, 0, 2, 1]);

    // No explicit address: the proxy-served default, not NXDOMAIN.
    let default_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: None,
        ..DnsPolicy::default()
    };
    let default = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), default_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&default, 0x1005, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("default sink parses");
    assert_eq!(
        records[0].rdata,
        vec![192, 0, 2, 1],
        "default sinkhole must answer its address"
    );
}

#[test]
fn monitor_mode_relays_soft_denies_as_would_deny() {
    let monitoring = harness(
        bundle(
            Mode::Monitor,
            DefaultAction::Deny,
            vec![allow_rule("npm", &["registry.npmjs.org"])],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response =
        ask(&monitoring, 0x1005, b"\x04evil\x07example\x03com\x00", 1).expect("relayed in monitor");
    assert_eq!(response[3] & 0x0f, 0);
    monitoring
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    let record = next_record(&monitoring);
    assert_eq!(record.verdict, RecordVerdict::WouldDeny);
    assert_eq!(record.mode, Mode::Monitor);
    assert!(
        monitoring.daemon.requests.try_recv().is_err(),
        "monitor must not insert: no T1 consumer"
    );
}

#[test]
fn observed_table_isolates_names_workspaces_and_expiry() {
    let table = ObservedTable::new();
    let workspace: IpAddr = "10.200.0.12".parse().unwrap();
    let other: IpAddr = "10.200.0.13".parse().unwrap();
    let addr: IpAddr = "10.200.0.1".parse().unwrap();
    table.note(workspace, "tls.test", &[addr], 60);
    assert!(table.contains(workspace, "tls.test", addr));
    // Another name sharing the workspace must not inherit it.
    assert!(!table.contains(workspace, "server.test", addr));
    // Another workspace must not inherit it either.
    assert!(!table.contains(other, "tls.test", addr));
    // Zero TTL expires on arrival.
    table.note(workspace, "gone.test", &[addr], 0);
    assert!(!table.contains(workspace, "gone.test", addr));
}
