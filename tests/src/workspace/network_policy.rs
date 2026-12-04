use super::*;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};

fn temp_workspace(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-monitor-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp workspace dir");
    dir
}

#[test]
fn monitor_marker_presence_is_the_switch() {
    let dir = temp_workspace("marker");
    assert!(!network_monitor_enabled(&dir));
    std::fs::write(monitor_marker_path(&dir), "on\n").expect("write marker");
    assert!(network_monitor_enabled(&dir));
    std::fs::remove_file(monitor_marker_path(&dir)).expect("remove marker");
    assert!(!network_monitor_enabled(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monitor_toggle_rejects_unknown_workspaces() {
    let dir = temp_workspace("unknown");
    let error = set_network_monitor(&dir, "demo", "app", true).expect_err("unknown workspace");
    assert!(
        format!("{error:#}").contains("demo"),
        "unexpected error: {error:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn raw_bundle(default: DefaultAction, rules: Vec<RawRule>) -> RawPolicyBundle {
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(default),
            rules,
            lists: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Ip,
        dns: DnsPolicy::default(),
        response: Default::default(),
        quic: Default::default(),
    }
}

fn allow_rule(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: Action::Allow,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: cidrs.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: std::collections::BTreeMap::new(),
    }
}

fn fixture_state(case: &str, ip: &str) -> (PathBuf, PathBuf) {
    let state = temp_workspace(case);
    let workspace_path = state.join("ws");
    std::fs::create_dir_all(&workspace_path).expect("workspace dir");
    let sandbox = crate::sandbox::SandboxMetadata {
        id: "sb-d3".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: state.join("sb").to_string_lossy().to_string(),
        rootfs_path: state.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    };
    let workspace = crate::workspace::WorkspaceMetadata {
        id: "ws-d3".to_string(),
        sandbox_id: sandbox.id.clone(),
        name: "ws".to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: workspace_path.to_string_lossy().to_string(),
        filesystem_path: state.join("fs").to_string_lossy().to_string(),
        filesystem_mount_target: "/home".to_string(),
        home_mount_source_path: None,
        sandbox_rootfs_path: sandbox.rootfs_path.clone(),
        overlay_home_base_path: String::new(),
        overlay_home_upper_path: String::new(),
        overlay_home_work_path: String::new(),
        overlay_home_merged_path: String::new(),
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        status: crate::workspace::WorkspaceStatus::Stopped,
        runtime_pid: None,
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: crate::workspace::WorkspaceLimits::default(),
        assigned_ip: Some(ip.to_string()),
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    crate::registry::with_registry_mut(&state, |registry| {
        registry.sandboxes.insert(
            sandbox.id.clone(),
            crate::registry::RegistrySandbox {
                metadata: sandbox.clone(),
                workspaces: [(workspace.id.clone(), workspace.clone())]
                    .into_iter()
                    .collect(),
            },
        );
        Ok(())
    })
    .expect("write fixture registry");
    (state, workspace_path)
}

#[test]
fn new_model_writes_refuse_enforcing_legacy_policies() {
    let (state, workspace_path) = fixture_state("excl-new", "10.200.9.60");
    WorkspaceNetworkPolicy::from_preset("none")
        .expect("preset")
        .write(&workspace_path)
        .expect("write legacy");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    let error = set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect_err("must refuse");
    assert!(
        format!("{error:#}").contains("legacy"),
        "unexpected error: {error:#}"
    );
    assert!(
        crate::network::policy_doc::read_doc(&workspace_path)
            .expect("read")
            .is_none(),
        "refused writes must not leave a document"
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn legacy_writes_refuse_over_new_model_documents() {
    let (state, workspace_path) = fixture_state("excl-old", "10.200.9.61");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    crate::network::policy_doc::store_doc(&workspace_path, bundle, None, AdminFlags::default())
        .expect("store doc");
    let legacy = WorkspaceNetworkPolicy::from_preset("none").expect("preset");
    let error = set_workspace_network_policy_committed(&state, "sb", "ws", &legacy)
        .expect_err("must refuse");
    assert!(
        format!("{error:#}").contains("new-model"),
        "unexpected error: {error:#}"
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn stopped_applies_record_intent_on_both_backends() {
    let (state, workspace_path) = fixture_state("stopped", "10.200.9.62");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("lan", &[], &["10.20.0.0/16"])],
    );
    let doc =
        crate::network::policy_doc::store_doc(&workspace_path, bundle, None, AdminFlags::default())
            .expect("store");
    for backend in [
        crate::network::policy_doc::AppliedBackend::Nft,
        crate::network::policy_doc::AppliedBackend::Legacy,
    ] {
        let target = ApplyTarget {
            workspace_path: workspace_path.clone(),
            pid: None,
            assigned_ip: Some("10.200.9.62".to_string()),
            running: false,
            fresh: false,
            rootfs_path: None,
        };
        let compiled_full = compile(doc.bundle.clone(), AdminFlags::default()).expect("compiles");
        let report = apply_with_backend(&state, &target, &doc, &compiled_full, backend)
            .expect("stopped applies never touch the kernel");
        assert_eq!(report["generation"], serde_json::json!(1));
        assert_eq!(report["running"], serde_json::json!(false));
        assert_eq!(report["flows_revoked"], serde_json::json!(0));
        let applied = crate::network::policy_doc::read_applied(&workspace_path)
            .expect("read")
            .expect("recorded");
        assert_eq!(applied.generation, 1);
        assert_eq!(applied.backend, backend);
    }
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn revocation_condemns_narrowed_shared_and_unattributed() {
    use std::collections::HashMap;
    use std::net::IpAddr;

    let compile_bundle = |bundle| {
        compile(bundle, AdminFlags::default())
            .expect("compiles")
            .policy
    };
    // Narrowing: the name that admitted the address lost access.
    let narrowed = compile_bundle(raw_bundle(DefaultAction::Deny, Vec::new()));
    let mut attribution = HashMap::new();
    attribution.insert(
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        vec!["gone.example".to_string()],
    );
    let condemn = revoke_condemned(&narrowed, &attribution, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    // Unchanged: the admitting name still allows.
    let kept = compile_bundle(raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["gone.example"], &[])],
    ));
    let condemn = revoke_condemned(&kept, &attribution, false);
    assert!(!condemn("93.184.216.34".parse().unwrap()));
    // Shared IP: any denied admitter condemns.
    let mut shared = HashMap::new();
    shared.insert(
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        vec!["gone.example".to_string(), "kept.example".to_string()],
    );
    let partial = compile_bundle(raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["kept.example"], &[])],
    ));
    let condemn = revoke_condemned(&partial, &shared, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    // Unattributed: default-deny condemns, default-allow keeps.
    let empty: HashMap<IpAddr, Vec<String>> = HashMap::new();
    let condemn = revoke_condemned(&narrowed, &empty, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    let open = compile_bundle(raw_bundle(DefaultAction::Allow, Vec::new()));
    let condemn = revoke_condemned(&open, &empty, false);
    assert!(!condemn("93.184.216.34".parse().unwrap()));
    // ...unless a CIDR deny matches the address itself.
    let mut blocked = allow_rule("d", &[], &["93.184.216.0/24"]);
    blocked.action = enclave_netpolicy::rule::Action::Deny;
    let lan = compile_bundle(raw_bundle(DefaultAction::Allow, vec![blocked]));
    let condemn = revoke_condemned(&lan, &empty, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
}
