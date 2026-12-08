use super::*;

pub(crate) fn temp_workspace(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-monitor-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp workspace dir");
    dir
}

pub(crate) fn raw_bundle(default: DefaultAction, rules: Vec<RawRule>) -> RawPolicyBundle {
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(default),
            rules,
            lists: Vec::new(),
            profiles: Vec::new(),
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
        tls: Default::default(),
    }
}

pub(crate) fn allow_rule(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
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

pub(crate) fn fixture_state(case: &str, ip: &str) -> (PathBuf, PathBuf) {
    let state = temp_workspace(case);
    let workspace_path = state.join("ws");
    std::fs::create_dir_all(&workspace_path).expect("workspace dir");
    let sandbox = crate::sandbox::SandboxMetadata {
        mesh_links: Vec::new(),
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

pub(crate) fn template_manifest(
    name: &str,
    version: &str,
    layer: Option<RawLayerDocument>,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "version": version,
        "project": "default",
        "created_at": "2026-01-01T00:00:00Z",
        "source_sandbox": "sb",
        "source_workspace": "ws",
        "workspace": {
            "limits": {},
            "auth_providers": [],
            "owner": null,
            "env_tokens": [],
            "clear_tmp_on_restart": false,
            "keep_running": false,
            "idle_stop_after_secs": null,
            "destroy_after_secs": null,
            "netpolicy_layer": layer,
        },
    })
}

pub(crate) fn fixture_with_template(case: &str) -> (PathBuf, PathBuf) {
    let (state, workspace_path) = fixture_state(case, "10.200.9.64");
    let mut deny = allow_rule("t-deny", &["evil.test"], &[]);
    deny.action = Action::Deny;
    let manifest = template_manifest(
        "base",
        "1.0.0",
        Some(RawLayerDocument {
            default: None,
            rules: vec![deny],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        }),
    );
    let dir = state.join("templates").join("base").join("1.0.0");
    std::fs::create_dir_all(&dir).expect("template dir");
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).expect("json"),
    )
    .expect("manifest");
    (state, workspace_path)
}

pub(crate) fn stored_rules(workspace_path: &Path) -> Vec<enclave_netpolicy::rule::RawRule> {
    crate::network::policy_doc::read_doc(workspace_path)
        .expect("read")
        .expect("doc")
        .bundle
        .layers[&Layer::Workspace]
        .rules
        .clone()
}
