use super::*;

#[test]
fn l7_static_steering_redirects_allow_cidrs_only_for_url_policies() {
    // URL-bearing policy: the gated redirect steers the allow rule's
    // static CIDRs alongside its dynamic pins, so direct-IP dials
    // still reach T3/T4 instead of relaying past them.
    let mut gated = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![
            raw_rule(
                "server",
                Action::Allow,
                &["server.test"],
                &["10.200.0.0/24"],
            ),
            raw_url_rule("files", Action::Allow, &["http://files.test/pub/**"]),
        ],
    );
    gated.enforcement = EnforcementLevel::Url;
    let policy = compiled(gated);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @static_allow_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );

    // Same shape without URL matchers: static CIDRs stay direct (an
    // owned sinkhole must refuse fast, unredirected).
    let mut plain = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule(
            "server",
            Action::Allow,
            &["server.test"],
            &["10.200.0.0/24"],
        )],
    );
    plain.enforcement = EnforcementLevel::Sni;
    let policy = compiled(plain);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"),
        "{script}"
    );
    assert!(
        !script.contains("ip daddr @static_allow_v4_0 meta mark"),
        "{script}"
    );

    // Deny statics never steer, even under a URL policy: denied
    // traffic drops at T1 and must never reach the proxy.
    let mut guarded = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![
            raw_rule("blocked", Action::Deny, &[], &["192.0.2.0/24"]),
            raw_url_rule("files", Action::Allow, &["http://files.test/pub/**"]),
        ],
    );
    guarded.enforcement = EnforcementLevel::Url;
    let policy = compiled(guarded);
    let script = ruleset(&input(&policy));
    assert!(
        !script.contains("ip daddr @static_deny_v4_0 meta mark"),
        "{script}"
    );
}
