use super::*;

#[test]
fn sni_and_host_follow_the_name_decision() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let allowed = decide_connection(
        &policy,
        false,
        &tls(Some("example.com")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
    assert_eq!(allowed.record, RecordVerdict::Allow);
    assert_eq!(allowed.rule_id.as_deref(), Some("web"));

    let denied = decide_connection(
        &policy,
        false,
        &tls(Some("evil.example")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Close)));
    assert_eq!(denied.record, RecordVerdict::Deny);

    let http_denied = decide_connection(
        &policy,
        false,
        &http(Some("evil.example")),
        &"93.184.216.34:80".parse().unwrap(),
        &EmptyLists,
    );
    assert!(matches!(
        http_denied.verdict,
        T3Verdict::Deny(DenyHow::Http403 { .. })
    ));
}

#[test]
fn unlisted_sni_cannot_ride_an_admitted_address() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule(
            "web",
            RuleAction::Allow,
            &["example.com"],
            &["93.184.216.0/24"],
        )],
    );
    // Listed SNI to an admitted address splices, attributed to the
    // admitting name rule rather than the CIDR branch.
    let allowed = decide_connection(
        &policy,
        false,
        &tls(Some("example.com")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
    assert_eq!(allowed.record, RecordVerdict::Allow);
    assert_eq!(allowed.rule_id.as_deref(), Some("web"));
    // Unlisted SNI to the same admitted address denies by default.
    let denied = decide_connection(
        &policy,
        false,
        &tls(Some("evil.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(denied.verdict, T3Verdict::Deny(_)));
    assert_eq!(denied.record, RecordVerdict::Deny);
    assert_eq!(denied.reason, Reason::Default);
    assert_eq!(denied.rule_id.as_deref(), Some("default"));
}

#[test]
fn default_allow_admits_unlisted_sni_but_deny_rules_block() {
    let policy = policy(
        DefaultAction::Allow,
        vec![
            raw_rule("web", RuleAction::Allow, &["example.com"], &[]),
            raw_rule("bad", RuleAction::Deny, &["evil.test"], &[]),
        ],
    );
    let open = decide_connection(
        &policy,
        false,
        &tls(Some("random.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(open.verdict, T3Verdict::Splice));
    assert_eq!(open.record, RecordVerdict::Allow);
    assert_eq!(open.rule_id.as_deref(), Some("default"));
    let blocked = decide_connection(
        &policy,
        false,
        &tls(Some("evil.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(blocked.verdict, T3Verdict::Deny(_)));
    assert_eq!(blocked.record, RecordVerdict::Deny);
    assert_eq!(blocked.rule_id.as_deref(), Some("bad"));
}

#[test]
fn missing_names_need_static_cover_or_permission() {
    let policy = policy(
        DefaultAction::Deny,
        vec![
            raw_rule("lan", RuleAction::Allow, &[], &["10.20.0.0/16"]),
            raw_rule(
                "web",
                RuleAction::Allow,
                &["example.com"],
                &["10.30.0.0/16"],
            ),
        ],
    );
    let covered = decide_connection(&policy, false, &tls(None), &dst("10.20.1.9"), &EmptyLists);
    assert!(matches!(covered.verdict, T3Verdict::Splice));
    assert_eq!(covered.rule_id.as_deref(), Some("lan"));
    // A domain rule's CIDR does not cover nameless access: the name
    // is required.
    let named = decide_connection(&policy, false, &tls(None), &dst("10.30.1.9"), &EmptyLists);
    assert!(matches!(named.verdict, T3Verdict::Deny(_)));
    assert_eq!(named.reason, Reason::NoSni);

    let bare = decide_connection(&policy, false, &tls(None), &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(bare.verdict, T3Verdict::Deny(_)));
    assert_eq!(bare.reason, Reason::NoSni);

    let mut open = policy;
    open.tls.allow_no_sni = true;
    let permitted = decide_connection(&open, false, &tls(None), &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(permitted.verdict, T3Verdict::Splice));
}

#[test]
fn ech_blocks_by_default_and_evaluates_outer_when_allowed() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let peeked = Peeked::Tls(enclave_netpolicy::peek::ClientHello {
        sni: Some("example.com".to_string()),
        alpn: Vec::new(),
        has_ech: true,
    });
    let blocked = decide_connection(&policy, false, &peeked, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(blocked.verdict, T3Verdict::Deny(_)));
    assert_eq!(blocked.reason, Reason::EchBlocked);

    let mut outer = policy;
    outer.tls.ech = enclave_netpolicy::policy::EchMode::OuterSniOnly;
    let allowed = decide_connection(&outer, false, &peeked, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
}

#[test]
fn unknown_and_invalid_follow_mode_and_knob() {
    let policy = policy(DefaultAction::Deny, Vec::new());
    let unknown = decide_connection(
        &policy,
        false,
        &Peeked::Unknown,
        &dst("8.8.8.8"),
        &EmptyLists,
    );
    assert!(matches!(unknown.verdict, T3Verdict::Deny(DenyHow::Reset)));

    let mut soft = policy;
    soft.mode = Mode::Monitor;
    let observed = decide_connection(&soft, false, &Peeked::Unknown, &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(observed.verdict, T3Verdict::Splice));
    assert_eq!(observed.record, RecordVerdict::WouldDeny);
}

#[test]
fn host_values_strip_to_bare_names() {
    assert_eq!(host_name("example.com"), Some("example.com".to_string()));
    assert_eq!(
        host_name("example.com:8080"),
        Some("example.com".to_string())
    );
    assert_eq!(
        host_name("user@example.com"),
        Some("example.com".to_string())
    );
    assert_eq!(host_name("[::1]:8080"), Some("::1".to_string()));
    assert_eq!(host_name("example.com."), Some("example.com".to_string()));
    assert_eq!(host_name(""), None);
    assert_eq!(host_name(":8080"), None);
}
