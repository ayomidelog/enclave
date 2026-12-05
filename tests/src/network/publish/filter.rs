use std::net::IpAddr;

use super::*;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    AdminFlags, DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;

fn policy(value: serde_json::Value) -> WorkspaceNetworkPolicy {
    serde_json::from_value(value).expect("policy")
}

fn store_doc_with_ingress(root: &std::path::Path, allow_from: &[&str], deny_from: &[&str]) {
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy {
                allow_from: allow_from.iter().map(ToString::to_string).collect(),
                deny_from: deny_from.iter().map(ToString::to_string).collect(),
                publish: Vec::new(),
            },
        },
    );
    crate::network::policy_doc::store_doc(
        root,
        root,
        RawPolicyBundle {
            layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Ip,
            dns: DnsPolicy::default(),
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        },
        None,
        AdminFlags::default(),
    )
    .expect("store doc");
}

fn filter_dir(case: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "enclave-publish-filter-{case}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("root");
    root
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

#[test]
fn a_new_model_document_evaluates_its_ingress_section() {
    let root = filter_dir("doc");
    store_doc_with_ingress(&root, &["127.0.0.0/8"], &[]);
    assert!(allow(Some(&root), "127.0.0.1".parse().unwrap(), 8080));
    assert!(!allow(Some(&root), "10.9.8.7".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);

    let root = filter_dir("deny");
    store_doc_with_ingress(&root, &[], &["127.0.0.1/32"]);
    assert!(!allow(Some(&root), "127.0.0.1".parse().unwrap(), 8080));
    assert!(allow(Some(&root), "10.9.8.7".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_new_model_document_owns_the_verdict_over_legacy_rules() {
    let root = filter_dir("owns");
    // Legacy rules would admit the peer; the document's deny wins
    // because the document owns the workspace.
    std::fs::write(
        root.join("network-policy.json"),
        serde_json::json!({"ingress": [{"from": ["10.0.0.0/8"], "ports": [], "protocol": "tcp"}]})
            .to_string(),
    )
    .expect("legacy policy");
    store_doc_with_ingress(&root, &[], &["10.0.0.0/8"]);
    assert!(!allow(Some(&root), "10.9.8.7".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_corrupt_document_denies_and_a_layerless_one_admits() {
    let root = filter_dir("corrupt");
    std::fs::write(root.join("netpolicy.json"), b"not json").expect("doc");
    assert!(!allow(Some(&root), "127.0.0.1".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);

    let root = filter_dir("layerless");
    crate::network::policy_doc::store_doc(
        &root,
        &root,
        RawPolicyBundle {
            layers: std::collections::BTreeMap::new(),
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Ip,
            dns: DnsPolicy::default(),
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        },
        None,
        AdminFlags::default(),
    )
    .expect("store doc");
    assert!(allow(Some(&root), "127.0.0.1".parse().unwrap(), 8080));
    let _ = std::fs::remove_dir_all(root);
}
