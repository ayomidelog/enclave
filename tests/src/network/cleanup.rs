use super::{
    cleanup::teardown_workspace_network_rules_removed, nat::remove_workspaces_anti_spoofing,
    teardown_workspace_network, NetworkCleanupFailure, NetworkCleanupReport,
};

#[test]
fn invalid_workspace_ip_produces_an_incomplete_cleanup_report() {
    let report = teardown_workspace_network("not-an-enclave-ip", "ws-1");
    assert!(!report.is_complete());
    assert_eq!(report.workspace_id, "ws-1");
    assert_eq!(report.failures[0].resource, "workspace-ip");
}

#[test]
fn combined_removal_of_nothing_is_a_noop() {
    remove_workspaces_anti_spoofing(&[]).unwrap();
}

#[test]
fn rules_removed_path_keeps_the_invalid_ip_report() {
    let report = teardown_workspace_network_rules_removed("not-an-enclave-ip", "ws-1");
    assert!(!report.is_complete());
    assert!(!report.anti_spoof_rules_absent);
    assert_eq!(report.failures[0].resource, "workspace-ip");
}

#[test]
fn rules_removed_path_completes_when_the_veth_is_already_gone() {
    let report = teardown_workspace_network_rules_removed("10.200.0.10", "ws-1");
    assert!(report.anti_spoof_rules_absent);
    assert!(report.veth_absent);
    assert!(report.failures.is_empty());
    assert!(report.is_complete());
}

#[test]
fn network_cleanup_report_requires_all_resources_to_be_absent() {
    let report = NetworkCleanupReport {
        workspace_id: "ws-1".to_string(),
        assigned_ip: "10.200.0.10".to_string(),
        veth_host: Some("veth-10-abcdef".to_string()),
        anti_spoof_rules_absent: true,
        veth_absent: true,
        failures: Vec::new(),
    };
    assert!(report.is_complete());
}

#[test]
fn network_cleanup_report_preserves_each_failed_resource() {
    let report = NetworkCleanupReport {
        workspace_id: "ws-1".to_string(),
        assigned_ip: "10.200.0.10".to_string(),
        veth_host: Some("veth-10-abcdef".to_string()),
        anti_spoof_rules_absent: false,
        veth_absent: true,
        failures: vec![NetworkCleanupFailure {
            resource: "anti-spoofing-rules".to_string(),
            message: "iptables denied deletion".to_string(),
        }],
    };
    assert!(!report.is_complete());
    assert_eq!(report.failures[0].resource, "anti-spoofing-rules");
}
