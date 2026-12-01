use std::net::IpAddr;

use super::*;

fn policy(value: serde_json::Value) -> WorkspaceNetworkPolicy {
    serde_json::from_value(value).expect("policy")
}

#[test]
fn an_empty_ingress_list_keeps_published_ports_open() {
    let peer: IpAddr = "203.0.113.9".parse().expect("peer");
    assert!(allow_policy(&policy(serde_json::json!({})), peer, 8080));
}

#[test]
fn ingress_rules_match_sources_ports_and_tcp_only() {
    let policy = policy(serde_json::json!({
        "ingress": [
            {"from": ["10.0.0.0/8"], "ports": [8080], "protocol": "tcp"},
            {"from": ["2001:db8::/32"], "ports": [], "protocol": "tcp"},
            {"from": ["192.0.2.0/24"], "ports": [9090], "protocol": "udp"}
        ]
    }));
    assert!(allow_policy(&policy, "10.1.2.3".parse().unwrap(), 8080));
    assert!(!allow_policy(&policy, "10.1.2.3".parse().unwrap(), 8081));
    assert!(!allow_policy(&policy, "192.0.2.4".parse().unwrap(), 9090));
    assert!(allow_policy(&policy, "2001:db8::1".parse().unwrap(), 1234));
    assert!(allow_policy(&policy, "2001:db8::2".parse().unwrap(), 8580));
}

#[test]
fn an_empty_source_list_matches_any_peer() {
    let policy = policy(serde_json::json!({
        "ingress": [{"ports": [8080], "protocol": "tcp"}]
    }));
    assert!(allow_policy(&policy, "203.0.113.9".parse().unwrap(), 8080));
}

#[test]
fn a_missing_policy_file_allows_the_connection() {
    let root =
        std::env::temp_dir().join(format!("enclave-publish-filter-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("root");
    assert!(allow(Some(&root), "203.0.113.9".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_malformed_policy_file_denies_the_connection() {
    let root =
        std::env::temp_dir().join(format!("enclave-publish-filter-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(root.join("network-policy.json"), b"not json").expect("policy");
    assert!(!allow(Some(&root), "203.0.113.9".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);
}
