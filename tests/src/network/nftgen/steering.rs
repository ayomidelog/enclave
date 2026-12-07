use super::*;

#[test]
fn doh_sets_and_drops_render_empty_until_feeds_populate() {
    // The mechanism (interval sets plus 443 drops naming them) ships;
    // list contents arrive with feeds. The timeout flag lets resolved
    // endpoints expire with the answer TTL
    // while static networks install without one.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set doh_v4 {"), "{script}");
    assert!(script.contains("set doh_v6 {"), "{script}");
    assert!(script.contains("flags interval,timeout;"), "{script}");
    assert!(
        script.contains("ip daddr @doh_v4 tcp dport 443 counter drop"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @doh_v6 tcp dport 443 counter drop"),
        "{script}"
    );
}

#[test]
fn t3_redirect_follows_enforcement_level_and_default() {
    // Ip level: no proxy rules at all.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("enclave-t3"), "{script}");
    assert!(!script.contains("127.0.0.1 tcp dport"), "{script}");

    // Sni + default-deny: gated per allow set.
    let mut sni = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
    );
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
    // The rewritten daddr (127.0.0.1) needs its own accept ahead of the
    // static loopback block; REDIRECT leaves oif on the egress device.
    let proxy_pos = script
        .find("ip daddr 127.0.0.1 tcp dport 8443 counter accept")
        .expect("proxy accept must render");
    let deny_pos = script
        .find("ip daddr @static_deny_v4 counter drop")
        .expect("static deny must render");
    assert!(proxy_pos < deny_pos, "{script}");

    // Sni + default-allow: ungated, but still v4-only: the proxy
    // listens v4, so the redirect must not catch v6.
    let mut open = bundle(Mode::Enforce, DefaultAction::Allow, Vec::new());
    open.enforcement = EnforcementLevel::Sni;
    let policy = compiled(open);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } meta nfproto ipv4 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );

    // Sni + monitor: ungated (observe everything), v4-only likewise.
    let mut observing = bundle(Mode::Monitor, DefaultAction::Deny, Vec::new());
    observing.enforcement = EnforcementLevel::Sni;
    let policy = compiled(observing);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } meta nfproto ipv4 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
}

#[test]
fn allow_lists_get_indexed_dynamic_sets_and_redirects() {
    use enclave_netpolicy::policy::RawListReference;
    let mut doc = bundle(Mode::Enforce, DefaultAction::Deny, Vec::new());
    if let Some(layer) = doc
        .layers
        .get_mut(&enclave_netpolicy::policy::Layer::Workspace)
    {
        layer.lists = vec![
            RawListReference {
                reference: "ads@1".to_string(),
                action: Action::Allow,
                exceptions: Vec::new(),
                categories: Vec::new(),
            },
            RawListReference {
                reference: "trackers@2".to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories: Vec::new(),
            },
        ];
    }
    let policy = compiled(doc);
    assert_eq!(
        list_ids_in_order(&policy),
        vec!["list:ads@1".to_string()],
        "deny lists admit nothing, so only allows index"
    );
    let script = ruleset(&input(&policy));
    assert!(script.contains("set list_v4_0"), "{script}");
    assert!(script.contains("set list_v6_0"), "{script}");
    assert!(!script.contains("list_v4_1"), "{script}");
    assert!(
        script.contains("ip daddr @list_v4_0 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @list_v6_0 counter accept"),
        "{script}"
    );
    // Ip level: no T3 redirect for the list set.
    assert!(!script.contains("redirect"), "{script}");
    // SNI level: the gated redirect covers the list set too.
    let mut sni = bundle(Mode::Enforce, DefaultAction::Deny, Vec::new());
    if let Some(layer) = sni
        .layers
        .get_mut(&enclave_netpolicy::policy::Layer::Workspace)
    {
        layer.lists = vec![RawListReference {
            reference: "ads@1".to_string(),
            action: Action::Allow,
            exceptions: Vec::new(),
            categories: Vec::new(),
        }];
    }
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @list_v4_0 meta mark != 0xeac1 counter redirect to :8443"),
        "{script}"
    );
}

#[test]
fn protocol_drops_sort_between_port_naming_and_portless_allows() {
    // Only a rule naming the port wins over DoT/QUIC drops; a
    // portless allow (even a wide static one) must not preempt them.
    let mut naming = raw_rule("dot", Action::Allow, &[], &["10.9.0.0/16"]);
    naming.ports = vec![PortSpecWire::Single(853)];
    let open = raw_rule("lan", Action::Allow, &[], &["10.200.0.0/24"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![open, naming],
    ));
    let script = ruleset(&input(&policy));
    let named = script
        .find("tcp dport 853")
        .expect("port-naming allow must render");
    let drop = script
        .find("tcp dport 853 counter drop")
        .expect("DoT drop must render");
    let portless = script
        .find("ip daddr @static_allow_v4_0 counter accept")
        .expect("portless allow must render");
    assert!(named < drop, "{script}");
    assert!(drop < portless, "{script}");
    // QUIC likewise sorts above the portless static cover.
    let quic = script
        .find("udp dport 443 counter drop")
        .expect("QUIC drop must render");
    assert!(quic < portless, "{script}");
}
