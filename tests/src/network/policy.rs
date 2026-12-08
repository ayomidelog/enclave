use super::*;

#[test]
fn presets_validate_and_build_expected_rules() {
    let internet = WorkspaceNetworkPolicy::from_preset("internet").expect("internet");
    assert!(!internet.requires_rules());
    let none = WorkspaceNetworkPolicy::from_preset("none").expect("none");
    assert!(none.requires_rules());
    assert!(none.restore_script().contains("-j DROP"));
    assert!(!none
        .restore_script()
        .contains("-o eth0 -j ACCEPT\n-A ENCLAVE_EGRESS -j DROP"));
    let no_lan = WorkspaceNetworkPolicy::from_preset("internet-no-lan").expect("no lan");
    assert!(no_lan
        .restore_script()
        .contains("-d 192.168.0.0/16 -j DROP"));
    assert!(WorkspaceNetworkPolicy::from_preset("unknown").is_err());
}

#[test]
fn allow_rules_require_valid_targets_and_ports() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "egress": [
            {"to": ["203.0.113.0/24"], "ports": [443], "protocol": "tcp"}
        ]
    }))
    .expect("policy");
    policy.validate().expect("valid policy");
    let script = policy.restore_script();
    assert!(script.contains("-d 203.0.113.0/24 -p tcp --dport 443 -j ACCEPT"));

    let invalid: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "egress": [{"to": ["bad..name"]}]
    }))
    .expect("policy");
    assert!(invalid.validate().is_err());
}

#[test]
fn fqdn_rules_resolve_to_ipv4_destinations() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "egress": [{"to": ["localhost"], "ports": [8080], "protocol": "tcp"}]
    }))
    .expect("policy");
    policy.validate().expect("valid fqdn policy");
    assert!(policy.has_fqdn());
    let resolved = policy.resolved().expect("resolve localhost");
    let script = resolved.restore_script();
    assert!(script.contains("-d 127.0.0.1"), "{script}");

    let wildcard: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "egress": [{"to": ["*.example.com"]}]
    }))
    .expect("policy");
    wildcard
        .validate()
        .expect("wildcards validate for the proxy");
    let refused = wildcard.resolved();
    assert!(refused.is_err(), "iptables path cannot resolve wildcards");
    assert!(matches!(
        crate::error::code_of(&refused.expect_err("checked above")),
        crate::error::ErrorCode::NetworkPolicyUnsupported
    ));
}

#[test]
fn new_presets_expand_to_their_documented_shapes() {
    let registries =
        WorkspaceNetworkPolicy::from_preset("package-registries").expect("registries preset");
    registries.validate().expect("registries preset validates");
    assert_eq!(registries.default, PolicyDefault::Deny);
    assert!(registries.has_fqdn());
    assert!(registries
        .egress
        .iter()
        .any(|rule| rule.to.iter().any(|to| to == "registry.npmjs.org")));
    let bridged = WorkspaceNetworkPolicy::from_preset("host-bridge").expect("bridge preset");
    bridged.validate().expect("bridge preset validates");
    assert_eq!(bridged.default, PolicyDefault::Allow);
    assert!(!bridged.ingress.is_empty());
}

#[test]
fn dns_and_limits_sections_validate_their_fields() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "dns": {"mode": "proxy", "servers": ["1.1.1.1"], "log_queries": true},
        "limits": {"egress_bps": 1_000_000, "max_connections": 64}
    }))
    .expect("policy");
    policy.validate().expect("dns and limits validate");

    let bad_server: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "dns": {"servers": ["not-an-ip"]}
    }))
    .expect("policy");
    assert!(bad_server.validate().is_err());

    let no_dns_with_fqdn: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "dns": {"mode": "none"},
        "egress": [{"to": ["example.com"]}]
    }))
    .expect("policy");
    assert!(no_dns_with_fqdn.validate().is_err());

    let zero_limit: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "limits": {"max_connections": 0}
    }))
    .expect("policy");
    assert!(zero_limit.validate().is_err());
}

#[test]
fn ceilings_reject_forbidden_breadth() {
    let ceiling = NetworkCeiling {
        denied_presets: vec!["internet".to_string(), "host-bridge".to_string()],
        deny_default_allow: true,
        ..Default::default()
    };
    assert!(!ceiling.is_open());
    let internet = WorkspaceNetworkPolicy::from_preset("internet").expect("internet");
    let refused = ceiling.check(&internet).expect_err("internet is denied");
    assert!(matches!(
        crate::error::code_of(&refused),
        crate::error::ErrorCode::NetworkCeilingExceeded
    ));
    let open: WorkspaceNetworkPolicy =
        serde_json::from_value(serde_json::json!({"default": "allow"})).expect("open policy");
    assert!(ceiling.check(&open).is_err());
    let locked = WorkspaceNetworkPolicy::from_preset("none").expect("none");
    ceiling.check(&locked).expect("deny preset passes");
    NetworkCeiling::default()
        .check(&internet)
        .expect("open ceiling allows everything");
}

#[test]
fn allow_ceiling_caps_allow_targets_by_pattern_and_cidr() {
    let ceiling = NetworkCeiling {
        allow_domains: vec!["**.npmjs.org".to_string(), "github.com".to_string()],
        allow_cidrs: vec!["10.20.0.0/16".to_string()],
        ..Default::default()
    };
    ceiling.validate().expect("valid entries");
    assert!(!ceiling.is_open());
    let within: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "egress": [
            {"action": "allow", "to": ["registry.npmjs.org", "github.com", "10.20.4.9"]},
            {"action": "deny", "to": ["evil.example.com", "9.9.9.9"]},
        ],
    }))
    .expect("policy");
    ceiling.check(&within).expect("covered targets pass");
    for target in [
        "evil.example.com",
        "npmjs.org.evil.com",
        "*.other.org",
        "10.21.0.1",
        "10.20.0.0/15",
    ] {
        let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
            "default": "deny",
            "egress": [{"action": "allow", "to": [target]}],
        }))
        .expect("policy");
        let refused = ceiling
            .check(&policy)
            .expect_err(&format!("{target} breaches"));
        assert!(matches!(
            crate::error::code_of(&refused),
            crate::error::ErrorCode::NetworkCeilingExceeded
        ));
    }
    // Wildcard targets need wildcard ceilings that cover the whole set.
    let wild: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "egress": [{"action": "allow", "to": ["*.npmjs.org"]}],
    }))
    .expect("policy");
    ceiling.check(&wild).expect("**. covers *.");
    let strict = NetworkCeiling {
        allow_domains: vec!["*.npmjs.org".to_string()],
        ..Default::default()
    };
    strict.check(&wild).expect("identical patterns cover");
    let apex: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "egress": [{"action": "allow", "to": ["npmjs.org"]}],
    }))
    .expect("policy");
    assert!(strict.check(&apex).is_err());
    // Garbage entries refuse at validate time, not at check time.
    let bad = NetworkCeiling {
        allow_domains: vec!["not a name".to_string()],
        allow_cidrs: vec!["999.0.0.0/8".to_string()],
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

#[test]
fn policy_digests_are_stable_and_content_bound() {
    let first: WorkspaceNetworkPolicy =
        serde_json::from_value(serde_json::json!({"default": "deny"})).expect("policy");
    let second: WorkspaceNetworkPolicy =
        serde_json::from_value(serde_json::json!({"default": "deny"})).expect("policy");
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first.digest().len(), 64);
    let other: WorkspaceNetworkPolicy =
        serde_json::from_value(serde_json::json!({"default": "allow"})).expect("policy");
    assert_ne!(first.digest(), other.digest());
}

#[test]
fn validation_errors_carry_the_wire_code_and_rule_index() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "egress": [{"to": ["203.0.113.0/24"]}, {"to": ["bad..name"]}]
    }))
    .expect("policy");
    let error = policy.validate().expect_err("second rule is invalid");
    assert!(matches!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    let details = crate::error::details_of(&error).expect("details");
    assert_eq!(details["direction"], "egress");
    assert_eq!(details["rule"], 1);
}

#[test]
fn ingress_rules_build_an_input_chain() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "ingress": [{"from": ["10.0.0.0/8"], "ports": [8080], "protocol": "tcp"}]
    }))
    .expect("policy");
    policy.validate().expect("valid ingress policy");
    let script = policy.restore_script();
    assert!(script.contains(":ENCLAVE_INGRESS - [0:0]"), "{script}");
    assert!(
        script.contains("-s 10.0.0.0/8 -p tcp --dport 8080 -j ACCEPT"),
        "{script}"
    );
    assert!(script.contains("-A ENCLAVE_INGRESS -j DROP"), "{script}");
    assert!(script.contains("-A INPUT -j ENCLAVE_INGRESS"), "{script}");

    let invalid: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "ingress": [{"from": ["example.com"]}]
    }))
    .expect("policy");
    assert!(invalid.validate().is_err());
}

#[test]
fn replacing_keeps_foreign_rules_and_swaps_enclave_chains() {
    let saved = "# Generated by iptables-save\n*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:ENCLAVE_EGRESS - [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A OUTPUT -j ENCLAVE_EGRESS\n-A ENCLAVE_EGRESS -j DROP\nCOMMIT\n";
    let section =
        ":ENCLAVE_EGRESS - [0:0]\n-A ENCLAVE_EGRESS -o lo -j ACCEPT\n-A OUTPUT -j ENCLAVE_EGRESS\n";
    let script = splice_ruleset(saved, section);
    assert!(script.starts_with("*filter\n"), "{script}");
    assert!(script.ends_with("COMMIT\n"), "{script}");
    assert!(
        script.contains("-A INPUT -p tcp --dport 22 -j ACCEPT"),
        "{script}"
    );
    assert!(
        script.contains("-A ENCLAVE_EGRESS -o lo -j ACCEPT"),
        "{script}"
    );
    assert_eq!(
        script.matches("-A OUTPUT -j ENCLAVE_EGRESS").count(),
        1,
        "{script}"
    );
    assert!(!script.contains("-A ENCLAVE_EGRESS -j DROP"), "{script}");
}

#[test]
fn an_empty_policy_splice_removes_enclave_chains_only() {
    let saved = "*filter\n:INPUT ACCEPT [0:0]\n:ENCLAVE_EGRESS - [0:0]\n-A OUTPUT -j ENCLAVE_EGRESS\nCOMMIT\n";
    let script = splice_ruleset(saved, "");
    assert!(!script.contains("ENCLAVE_"), "{script}");
    assert!(script.contains(":INPUT ACCEPT [0:0]"), "{script}");
}

#[test]
fn iptables_listings_sum_by_verdict() {
    let listing = "Chain ENCLAVE_EGRESS (0 references)\n\
         pkts bytes target     prot opt in     out     source               destination\n\
         10   800 ACCEPT     all  --  *      *       0.0.0.0/0            0.0.0.0/0\n\
         3    240 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n";
    let mut counters = crate::network::nft::Counters::default();
    add_iptables_counters(&mut counters, listing);
    assert_eq!(counters.allowed_packets, 10);
    assert_eq!(counters.allowed_bytes, 800);
    assert_eq!(counters.denied_packets, 3);
    assert_eq!(counters.denied_bytes, 240);
}

#[test]
fn chain_section_is_empty_without_rules() {
    let internet = WorkspaceNetworkPolicy::from_preset("internet").expect("internet");
    assert!(internet.chain_section().is_empty());
    let none = WorkspaceNetworkPolicy::from_preset("none").expect("none");
    assert!(none.chain_section().contains("-A OUTPUT -j ENCLAVE_EGRESS"));
}

#[test]
fn disabled_dns_drops_port_53_and_connlimit_renders() {
    let policy: WorkspaceNetworkPolicy = serde_json::from_value(serde_json::json!({
        "default": "deny",
        "dns": {"mode": "none"},
        "egress": [{"to": ["203.0.113.1"], "ports": [443], "protocol": "tcp"}],
        "limits": {"max_connections": 42}
    }))
    .expect("policy");
    let script = policy.restore_script();
    assert!(script.contains("-p udp --dport 53 -j DROP"), "{script}");
    assert!(script.contains("-p tcp --dport 53 -j DROP"), "{script}");
    assert!(script.contains("--connlimit-above 42"), "{script}");
}
