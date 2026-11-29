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
    assert!(wildcard.validate().is_err());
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
