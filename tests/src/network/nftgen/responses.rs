use super::*;

#[test]
fn sinkhole_default_redirects_explicit_stays_owned() {
    use enclave_netpolicy::policy::{OnDeny, DEFAULT_SINKHOLE_V4};
    // Default sinkhole at SNI level: ungated T3 redirect, no owner set.
    let dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        ..DnsPolicy::default()
    };
    let mut sni = bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
        dns,
        ResponsePolicy::default(),
    );
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(&format!(
            "tcp dport {{ 80, 443 }} ip daddr {DEFAULT_SINKHOLE_V4} meta mark != 0xeac1 counter redirect to :8443"
        )),
        "{script}"
    );
    assert!(!script.contains("sinkhole_v4"), "{script}");
    // Explicit sinkhole: owned set plus a port-scoped accept ahead of
    // the static blocks, and no redirect of the owner's address.
    let owned_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: Some("10.9.9.9".parse().unwrap()),
        ..DnsPolicy::default()
    };
    let owned = bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
        owned_dns,
        ResponsePolicy::default(),
    );
    let policy = compiled(owned);
    let script = ruleset(&input(&policy));
    assert!(script.contains("set sinkhole_v4"), "{script}");
    assert!(script.contains("10.9.9.9/32"), "{script}");
    let accept = script
        .find("ip daddr @sinkhole_v4 tcp dport { 80, 443 } counter accept")
        .expect("sinkhole accept must render");
    let deny = script
        .find("ip daddr @static_deny_v4 counter drop")
        .expect("static deny must render");
    assert!(accept < deny, "{script}");
    assert!(!script.contains("ip daddr 10.9.9.9"), "{script}");
    // Other on_deny modes render neither.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("sinkhole"), "{script}");
}

#[test]
fn t3_ports_merge_tls_extras_deduped() {
    let mut bundle = bundle(Mode::Enforce, DefaultAction::Allow, Vec::new());
    bundle.enforcement = EnforcementLevel::Sni;
    bundle.tls.tls_ports = vec![8443, 443, 8443];
    let policy = compiled(bundle);
    let script = ruleset(&input(&policy));
    assert!(script.contains("tcp dport { 80, 443, 8443 }"), "{script}");
}

#[test]
fn dynamic_sets_carry_size_backstops() {
    // One runaway rule cannot grow its sets without bound; the
    // daemon's per-workspace cap sits beneath this per-set backstop.
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("size 65536"), "{script}");
}

#[test]
fn default_allow_keeps_hardcoded_and_protocol_drops() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("policy accept"), "{script}");
    assert!(
        script.contains("ip daddr @static_deny_v4 counter drop"),
        "{script}"
    );
    assert!(script.contains("tcp dport 853 counter drop"), "{script}");
    assert!(
        script.contains("counter accept comment \"enclave-allow\""),
        "{script}"
    );
    assert!(!script.contains("reject with tcp reset"), "{script}");
}

#[test]
fn monitor_installs_no_drops_but_hardcoded() {
    let mut allow = raw_rule("npm", Action::Allow, &["registry.npmjs.org"], &[]);
    allow.ports = vec![PortSpecWire::Single(443)];
    let deny = raw_rule("no-lan", Action::Deny, &[], &["10.0.0.0/8"]);
    let policy = compiled(bundle(
        Mode::Monitor,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("policy accept"), "{script}");
    assert!(
        script.contains("ip daddr @static_deny_v4 counter drop"),
        "{script}"
    );
    assert!(script.contains("dnat ip to 10.200.0.2:53"), "{script}");
    assert!(!script.contains("tcp dport 853"), "{script}");
    assert!(!script.contains("udp dport 443"), "{script}");
    assert!(!script.contains("@doh_v4"), "{script}");
    assert!(!script.contains("@allowed_v4_"), "{script}");
    assert!(!script.contains("static_allow"), "{script}");
    assert!(!script.contains("static_deny_v4_0"), "{script}");
}

#[test]
fn tcp_drop_response_omits_the_reject() {
    let response = ResponsePolicy {
        tcp: TcpResponse::Drop,
        ..ResponsePolicy::default()
    };
    let policy = compiled(bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        Vec::new(),
        DnsPolicy::default(),
        response,
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("reject"), "{script}");
    assert!(
        script.contains("counter drop comment \"enclave-deny\""),
        "{script}"
    );
}

#[test]
fn v6_absence_drops_the_family_presence_keeps_essentials() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let flat = ruleset(&input(&policy));
    assert!(flat.contains("meta nfproto ipv6 counter drop"), "{flat}");
    let v6 = ruleset(&GenInput {
        policy: &policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: true,
        host_local_allowed: false,
    });
    assert!(!v6.contains("meta nfproto ipv6 counter drop"), "{v6}");
    assert!(v6.contains("icmpv6 type { destination-unreachable"), "{v6}");
    assert!(
        v6.contains("meta nfproto ipv6 udp dport 53 counter drop"),
        "{v6}"
    );
    assert!(
        v6.contains("meta nfproto ipv6 tcp dport 53 counter drop"),
        "{v6}"
    );
}
