use super::*;

#[test]
fn allowlist_renders_dynamic_sets_hardcoded_dnat_and_drops() {
    let mut npm = raw_rule("npm", Action::Allow, &["registry.npmjs.org"], &[]);
    npm.ports = vec![PortSpecWire::Single(443)];
    npm.protocol = Some(Protocol::Tcp);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![npm]));
    let script = ruleset(&input(&policy));
    assert!(
        script.starts_with("destroy table inet enclave_ws\n"),
        "{script}"
    );
    assert!(script.contains("set allowed_v4_0 {"), "{script}");
    assert!(script.contains("set allowed_v6_0 {"), "{script}");
    assert!(
        script.contains("ip daddr @allowed_v4_0 tcp dport 443 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @allowed_v6_0 tcp dport 443 counter accept"),
        "{script}"
    );
    assert!(script.contains("169.254.0.0/16"), "{script}");
    assert!(script.contains("100.100.100.200/32"), "{script}");
    assert!(script.contains("127.0.0.0/8"), "{script}");
    assert!(
        script.contains("type nat hook output priority dstnat"),
        "{script}"
    );
    assert!(
        script.contains("udp dport 53 counter dnat ip to 10.200.0.2:53"),
        "{script}"
    );
    assert!(
        script.contains("tcp dport 853 counter drop comment \"enclave-deny\""),
        "{script}"
    );
    assert!(
        script.contains("udp dport 443 counter drop comment \"enclave-deny\""),
        "{script}"
    );
    assert!(
        script.contains("meta l4proto tcp counter reject with tcp reset"),
        "{script}"
    );
    assert!(script.contains("policy drop"), "{script}");
}

#[test]
fn denies_render_before_allows_with_per_rule_static_sets() {
    let mut allow = raw_rule("web", Action::Allow, &["example.com"], &[]);
    allow.ports = vec![PortSpecWire::Single(443)];
    allow.protocol = Some(Protocol::Tcp);
    let deny = raw_rule("no-lan", Action::Deny, &[], &["10.0.0.0/8"]);
    // Document order is allow-first; render order must be deny-first.
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set static_deny_v4_0 {"), "{script}");
    assert!(script.contains("elements = { 10.0.0.0/8 }"), "{script}");
    assert!(script.contains("set allowed_v4_1 {"), "{script}");
    let deny_at = line_index(&script, "ip daddr @static_deny_v4_0 counter drop");
    let allow_at = line_index(
        &script,
        "ip daddr @allowed_v4_1 tcp dport 443 counter accept",
    );
    assert!(deny_at < allow_at, "{script}");
}

#[test]
fn domain_denies_have_no_t1_footprint() {
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Allow,
        vec![raw_rule("no-evil", Action::Deny, &["evil.example"], &[])],
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("allowed_v4_0"), "{script}");
    assert!(!script.contains("static_deny_v4_0"), "{script}");
}

#[test]
fn url_only_allows_are_tcp_reachable_without_ports() {
    let mut rule = raw_rule("gh", Action::Allow, &[], &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 meta l4proto tcp counter accept"),
        "{script}"
    );
}

#[test]
fn mixed_url_and_domain_allows_lift_the_tcp_default() {
    let mut rule = raw_rule("both", Action::Allow, &["example.com"], &[]);
    rule.urls = vec!["https://example.com/a/**".to_string()];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @allowed_v6_0 counter accept"),
        "{script}"
    );
}

#[test]
fn ports_without_protocol_match_tcp_and_udp() {
    let mut rule = raw_rule("db", Action::Allow, &[], &["10.20.0.0/16"]);
    rule.ports = vec![PortSpecWire::Single(5432)];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @static_allow_v4_0 tcp dport 5432 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip daddr @static_allow_v4_0 udp dport 5432 counter accept"),
        "{script}"
    );
}

#[test]
fn port_ranges_and_lists_render_as_nft_sets() {
    let mut rule = raw_rule("web", Action::Allow, &["example.com"], &[]);
    rule.ports = vec![
        PortSpecWire::Single(443),
        PortSpecWire::Range("8000-8001".to_string()),
    ];
    rule.protocol = Some(Protocol::Tcp);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("tcp dport { 443, 8000-8001 } counter accept"),
        "{script}"
    );
}

#[test]
fn icmp_denies_with_ports_render_nothing_like_the_engine() {
    let mut deny = raw_rule("no-ping", Action::Deny, &[], &["203.0.113.0/24"]);
    deny.ports = vec![PortSpecWire::Single(80)];
    deny.protocol = Some(Protocol::Icmp);
    let mut allow = raw_rule("ping", Action::Allow, &[], &["198.51.100.0/24"]);
    allow.protocol = Some(Protocol::Icmp);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("203.0.113.0/24"), "{script}");
    assert!(
        script.contains("meta l4proto { icmp, ipv6-icmp } counter accept"),
        "{script}"
    );
}

#[test]
fn expired_rules_leave_no_footprint_and_compact_indices() {
    let mut lapsed = raw_rule("lapsed", Action::Allow, &[], &["10.9.0.0/24"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let live = raw_rule("live", Action::Allow, &[], &["10.8.0.0/24"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![lapsed, live],
    ));
    // Indices compact: the live rule takes slot 0 in both the script
    // and the insertion mapping.
    assert_eq!(rule_ids_in_order(&policy), vec!["live".to_string()]);
    let script = ruleset(&input(&policy));
    assert!(!script.contains("10.9.0.0/24"), "{script}");
    assert!(script.contains("10.8.0.0/24"), "{script}");
    assert!(script.contains("static_allow_v4_0"), "{script}");
    assert!(!script.contains("static_allow_v4_1"), "{script}");
    assert!(!script.contains("allowed_v4_1"), "{script}");
}
