use super::*;

#[test]
fn default_allow_defines_shared_sets_after_the_drops() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set allowed_v4 {"), "{script}");
    assert!(script.contains("set allowed_v6 {"), "{script}");
    assert!(
        script.contains("ip daddr @allowed_v4 counter accept"),
        "{script}"
    );
    let drop_at = line_index(&script, "tcp dport 853 counter drop");
    let shared_at = line_index(&script, "ip daddr @allowed_v4 counter accept");
    assert!(drop_at < shared_at, "{script}");
    let deny = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&deny));
    assert!(!script.contains("set allowed_v4 {"), "{script}");
}

#[test]
fn rule_ids_follow_generator_order() {
    let allow = raw_rule("b-second", Action::Allow, &["example.com"], &[]);
    let deny = raw_rule("a-first", Action::Deny, &[], &["10.0.0.0/8"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    assert_eq!(rule_ids_in_order(&policy), vec!["a-first", "b-second"]);
    assert_eq!(
        insertion_sets(Some(1)),
        ("allowed_v4_1".to_string(), "allowed_v6_1".to_string())
    );
    assert_eq!(
        insertion_sets(None),
        ("allowed_v4".to_string(), "allowed_v6".to_string())
    );
}

#[test]
fn legacy_translation_covers_cidrs_and_rejects_the_rest() {
    use crate::network::policy::{EgressAction, PolicyDefault};
    let mut web = raw_rule("web", Action::Allow, &[], &["10.20.0.0/16"]);
    web.ports = vec![PortSpecWire::Single(443)];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![web]));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    legacy.validate().expect("translated policy validates");
    assert_eq!(legacy.default, PolicyDefault::Deny);
    // Hardcoded first, the translated allow, then the protocol drops.
    assert_eq!(legacy.egress[0].action, EgressAction::Deny);
    assert!(legacy.egress[0].to.iter().any(|t| t == "127.0.0.0/8"));
    assert_eq!(legacy.egress[1].action, EgressAction::Allow);
    assert_eq!(legacy.egress[1].to, vec!["10.20.0.0/16".to_string()]);
    assert!(legacy.egress.iter().any(|rule| rule.ports == vec![853]));
    // Domains, ranges, and icmp fail loud.
    let domains = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("d", Action::Allow, &["example.com"], &[])],
    ));
    assert!(legacy_fallback(&domains, false).is_err());
    let mut ranged = raw_rule("r", Action::Allow, &[], &["10.0.0.0/8"]);
    ranged.ports = vec![PortSpecWire::Range("8000-8001".to_string())];
    let ranged = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![ranged]));
    assert!(legacy_fallback(&ranged, false).is_err());
    let mut icmp = raw_rule("i", Action::Allow, &[], &["10.0.0.0/8"]);
    icmp.protocol = Some(Protocol::Icmp);
    let icmp = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![icmp]));
    assert!(legacy_fallback(&icmp, false).is_err());
    // v6-only rules vanish (v4-only backend) without mistranslating.
    let v6 = raw_rule("v6", Action::Deny, &[], &["2001:db8::/32"]);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![v6]));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    assert!(
        legacy.egress.iter().all(|rule| !rule.to.is_empty()
            || rule.action == EgressAction::Deny && !rule.ports.is_empty()),
        "no match-all mistranslation: {legacy:?}"
    );
    // Monitor opens to hardcoded-only.
    let policy = compiled(bundle(
        Mode::Monitor,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &[], &["10.20.0.0/16"])],
    ));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    assert_eq!(legacy.default, PolicyDefault::Allow);
    assert_eq!(legacy.egress.len(), 1);
}

#[test]
fn input_chain_closes_direct_ingress_under_enforce_only() {
    let enforcing = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&enforcing));
    assert!(
        script.contains("type filter hook input priority 0; policy drop;"),
        "{script}"
    );
    assert!(script.contains("iifname \"lo\" counter accept"), "{script}");
    assert!(
        script.contains("ct state established,related counter accept"),
        "{script}"
    );
    for mode in [Mode::Monitor, Mode::Learn] {
        let observing = compiled(bundle(mode, DefaultAction::Deny, Vec::new()));
        let script = ruleset(&input(&observing));
        assert!(!script.contains("hook input"), "{script}");
    }
}

#[test]
fn input_chain_keeps_neighbor_discovery_with_v6_egress() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let v4 = ruleset(&input(&policy));
    assert!(!v4.contains("nd-neighbor-solicit"), "{v4}");
    let v6 = ruleset(&GenInput {
        policy: &policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: true,
        host_local_allowed: false,
    });
    assert!(v6.contains("nd-neighbor-solicit"), "{v6}");
}

#[test]
fn digests_are_stable_and_content_sensitive() {
    let first = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let second = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let a = ruleset(&input(&first));
    assert_eq!(digest(&a), digest(&ruleset(&input(&first))));
    assert_ne!(digest(&a), digest(&ruleset(&input(&second))));
    assert_eq!(digest(&a).len(), 64);
}
