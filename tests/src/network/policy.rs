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
        "egress": [{"to": ["not-an-address"]}]
    }))
    .expect("policy");
    assert!(invalid.validate().is_err());
}
