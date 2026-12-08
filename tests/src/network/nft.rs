use super::*;
use crate::network::policy::WorkspaceNetworkPolicy;

fn policy(value: serde_json::Value) -> WorkspaceNetworkPolicy {
    serde_json::from_value(value).expect("policy")
}

#[test]
fn ruleset_opens_with_an_atomic_replace() {
    let policy = policy(serde_json::json!({
        "default": "deny",
        "egress": [{"to": ["203.0.113.0/24"], "ports": [443], "protocol": "tcp"}]
    }));
    let resolved = policy.clone();
    let script = ruleset(&policy, &resolved);
    assert!(
        script.starts_with("destroy table inet enclave_ws\n"),
        "{script}"
    );
    // Restrictive policies drop IPv6 (legacy backend is v4-only) and the
    // cloud metadata address unless explicitly allowed.
    assert!(script.contains("ip6 daddr ::/0 counter drop"), "{script}");
    assert!(
        script.contains("ip daddr 169.254.169.254 counter drop"),
        "{script}"
    );
    assert!(
        script.contains("type filter hook output priority 0"),
        "{script}"
    );
    assert!(
        script.contains("ip daddr 203.0.113.0/24 tcp dport 443 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("counter drop comment \"enclave-deny\""),
        "{script}"
    );
}

#[test]
fn fqdn_allow_rules_match_a_timeout_set() {
    let policy = policy(serde_json::json!({
        "default": "deny",
        "egress": [{"to": ["example.com"], "ports": [443], "protocol": "tcp"}]
    }));
    let script = ruleset(&policy, &policy);
    assert!(script.contains("set allowed_v4_0"), "{script}");
    assert!(script.contains("flags timeout"), "{script}");
    assert!(
        script.contains("ip daddr @allowed_v4_0 tcp dport 443 counter accept"),
        "{script}"
    );
    let sets = fqdn_sets(&policy);
    assert_eq!(
        sets,
        vec![("example.com".to_string(), "allowed_v4_0".to_string())]
    );
    assert!(requires_proxy(&policy));
}

#[test]
fn limits_render_conn_count_and_rate_rules() {
    let policy = policy(serde_json::json!({
        "limits": {"egress_bps": 80_000_000, "max_connections": 16}
    }));
    let script = ruleset(&policy, &policy);
    assert!(script.contains("flags dynamic"), "{script}");
    assert!(
        script.contains("ct state new add @connlimit { ip daddr ct count over 16 }"),
        "{script}"
    );
    assert!(
        script.contains("limit rate over 9 mbytes/second"),
        "{script}"
    );
    assert_eq!(rate_parts(800), (100, "bytes"));
    assert_eq!(rate_parts(80_000), (9, "kbytes"));
}

#[test]
fn disabled_dns_drops_port_53_before_the_default() {
    let allow = policy(serde_json::json!({
        "default": "allow",
        "dns": {"mode": "none"}
    }));
    let script = ruleset(&allow, &allow);
    let drop = script.find("udp dport 53 counter drop").expect("dns drop");
    let default = script
        .rfind("counter accept comment \"enclave-allow\"")
        .expect("default");
    assert!(drop < default, "{script}");
}

#[test]
fn counters_sum_by_tag_comment() {
    let rendered = r#"{"nftables": [
        {"rule": {"comment": "enclave-allow", "expr": [{"counter": {"packets": 3, "bytes": 300}}, {"accept": null}]}},
        {"rule": {"comment": "enclave-deny", "expr": [{"counter": {"packets": 7, "bytes": 70}}, {"drop": null}]}},
        {"rule": {"comment": "other", "expr": [{"counter": {"packets": 99, "bytes": 99}}]}}
    ]}"#;
    let mut counters = Counters::default();
    add_chain_counters(&mut counters, rendered).expect("parse");
    assert_eq!(
        counters,
        Counters {
            allowed_packets: 3,
            allowed_bytes: 300,
            denied_packets: 7,
            denied_bytes: 70,
        }
    );
}

#[test]
fn admission_elements_carry_timeouts_and_attribution() {
    let rendered = admit_elements_arg(
        &["93.184.216.34".parse::<std::net::IpAddr>().unwrap()],
        310,
        "registry.npmjs.org npm",
    );
    assert_eq!(
        rendered,
        "93.184.216.34 timeout 310s comment \"registry.npmjs.org npm\""
    );
}

#[test]
fn set_elements_parse_addresses_with_comments() {
    let rendered = r#"{"nftables": [
        {"metainfo": {"version": "1.0.9"}},
        {"set": {"name": "allowed_v4_0", "elem": [
            {"elem": {"val": "93.184.216.34", "timeout": 310, "comment": "registry.npmjs.org npm"}},
            {"elem": {"val": "93.184.216.35", "timeout": 310}},
            {"elem": {"val": 42}}
        ]}}
    ]}"#;
    let elements = parse_set_elements(rendered, "allowed_v4_0").expect("parse");
    assert_eq!(elements.len(), 2);
    assert_eq!(elements[0].addr.to_string(), "93.184.216.34");
    assert_eq!(
        elements[0].comment.as_deref(),
        Some("registry.npmjs.org npm")
    );
    assert_eq!(elements[1].comment, None);
    assert!(parse_set_elements("{\"nftables\": []}", "x")
        .expect("empty")
        .is_empty());
}

#[test]
fn admission_comments_cannot_break_out_of_the_string() {
    assert_eq!(quote_comment("plain"), "\"plain\"");
    assert_eq!(
        quote_comment("evil\" ; drop table x; --"),
        "\"evil\\\" ; drop table x; --\""
    );
    assert_eq!(quote_comment("back\\slash"), "\"back\\\\slash\"");
}
