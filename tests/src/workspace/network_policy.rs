use super::*;
use enclave_netpolicy::compiler::compile;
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
fn profile_save_use_round_trips_validated_bundles() {
    let (state, workspace_path) = fixture_state("profiles", "10.200.9.61");
    // CIDR-only: `use` applies, and domains need the nft backend this
    // host may lack.
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &[], &["10.20.0.0/16"])],
    );
    let saved =
        save_netpolicy_profile(&state, "sb", "ws", "install", bundle).expect("saves valid profile");
    assert_eq!(saved["profile"], serde_json::json!("install"));
    let bad = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["sub*.example.com"], &[])],
    );
    save_netpolicy_profile(&state, "sb", "ws", "broken", bad).expect_err("invalid refuses");
    let missing =
        use_netpolicy_profile(&state, "sb", "ws", "nope").expect_err("unknown profile 404s");
    assert!(matches!(
        crate::error::code_of(&missing),
        crate::error::ErrorCode::NotFound
    ));
    let report = use_netpolicy_profile(&state, "sb", "ws", "install").expect("uses profile");
    assert_eq!(report["profile"], serde_json::json!("install"));
    assert_eq!(report["generation"], serde_json::json!(1));
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("reads")
        .expect("doc stored");
    assert_eq!(doc.generation, 1);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn validate_candidate_reports_without_storing() {
    let (state, workspace_path) = fixture_state("validate-cand", "10.200.9.62");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    let report = validate_netpolicy_candidate(&state, "sb", "ws", bundle).expect("validates");
    assert_eq!(report["valid"], serde_json::json!(true));
    assert_eq!(report["workspace"], serde_json::json!("ws"));
    let bad = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["sub*.example.com"], &[])],
    );
    let report = validate_netpolicy_candidate(&state, "sb", "ws", bad).expect("reports");
    assert_eq!(report["valid"], serde_json::json!(false));
    assert!(
        crate::network::policy_doc::read_doc(&workspace_path)
            .expect("reads")
            .is_none(),
        "validate stores nothing"
    );
    let mut layered = raw_bundle(DefaultAction::Deny, Vec::new());
    layered.layers.insert(
        Layer::System,
        RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    let error = validate_netpolicy_candidate(&state, "sb", "ws", layered)
        .expect_err("system layer refused");
    assert!(matches!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn explain_runs_the_stored_policy_with_real_lists() {
    use enclave_netpolicy::lists::ListFormat;
    let (state, workspace_path) = fixture_state("explain-live", "10.200.9.63");
    let error = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "example.com",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect_err("missing doc errors");
    assert!(matches!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    crate::network::lists::compile_version(
        &state,
        "allowlist",
        ListFormat::Plain,
        "listed.test\n",
        false,
    )
    .expect("compiles list");
    crate::network::lists::set_channel(&state, "allowlist", "stable", "1").expect("channel");
    let mut bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    bundle
        .layers
        .get_mut(&Layer::Workspace)
        .expect("layer")
        .lists = vec![enclave_netpolicy::policy::RawListReference {
        reference: "allowlist@stable".to_string(),
        action: Action::Allow,
        exceptions: Vec::new(),
        categories: Vec::new(),
    }];
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("stores doc");
    let allowed = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "listed.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(allowed["decision"]["verdict"], serde_json::json!("allow"));
    assert_eq!(allowed["generation"], serde_json::json!(1));
    let denied = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "other.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(denied["decision"]["verdict"], serde_json::json!("deny"));
    let _ = std::fs::remove_dir_all(&state);
    let _ = workspace_path;
}

fn template_manifest(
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

fn fixture_with_template(case: &str) -> (PathBuf, PathBuf) {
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

#[test]
fn template_layer_merges_pinned_and_reports_drift() {
    let (state, workspace_path) = fixture_with_template("tmpl");
    // Pin the workspace to the template version.
    let reference = {
        let manifest: crate::workspace::TemplateManifest = serde_json::from_str(
            &std::fs::read_to_string(
                state
                    .join("templates")
                    .join("base")
                    .join("1.0.0")
                    .join("manifest.json"),
            )
            .expect("read"),
        )
        .expect("parse");
        crate::workspace::TemplateRef {
            name: "base".to_string(),
            version: "1.0.0".to_string(),
            digest: crate::workspace::manifest_digest(&manifest),
        }
    };
    crate::registry::with_registry_mut(&state, |registry| {
        let workspace = registry
            .sandboxes
            .get_mut("sb-d3")
            .and_then(|sandbox| sandbox.workspaces.get_mut("ws-d3"))
            .expect("fixture workspace");
        workspace.template = Some(reference);
        Ok(())
    })
    .expect("pin template");
    // The pinned deny merges: the workspace allows evil.test, but
    // the template layer denies it at decision time.
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["evil.test"], &[])],
    );
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("stores");
    let explained = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "evil.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(explained["decision"]["verdict"], serde_json::json!("deny"));
    assert_eq!(
        explained["decision"]["terminal"]["layer"],
        serde_json::json!("template")
    );
    // No drift while pinned is newest and intact.
    let metadata = crate::workspace::workspace_metadata(&state, "sb", "ws").expect("metadata");
    let drift = template_network_drift(&state, &metadata);
    assert_eq!(drift["drifted"], serde_json::json!(false));
    assert_eq!(drift["digest_moved"], serde_json::json!(false));
    // A newer template version drifts (but never merges silently).
    let dir = state.join("templates").join("base").join("1.1.0");
    std::fs::create_dir_all(&dir).expect("template dir");
    let manifest = template_manifest("base", "1.1.0", None);
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).expect("json"),
    )
    .expect("manifest");
    let metadata = crate::workspace::workspace_metadata(&state, "sb", "ws").expect("metadata");
    let drift = template_network_drift(&state, &metadata);
    assert_eq!(drift["drifted"], serde_json::json!(true));
    assert_eq!(drift["latest"], serde_json::json!("1.1.0"));
    let _ = std::fs::remove_dir_all(&state);
    let _ = workspace_path;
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
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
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
    let doc = crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("store");
    for backend in [
        crate::network::policy_doc::AppliedBackend::Nft,
        crate::network::policy_doc::AppliedBackend::Legacy,
    ] {
        let target = ApplyTarget {
            workspace_path: workspace_path.clone(),
            workspace_name: "app".to_string(),
            pid: None,
            runtime_starttime_ticks: None,
            assigned_ip: Some("10.200.9.62".to_string()),
            running: false,
            fresh: false,
            rootfs_path: None,
        };
        let compiled_full = compile(doc.bundle.clone(), AdminFlags::default()).expect("compiles");
        let report = apply_with_backend(
            &state,
            &target,
            &doc,
            doc.bundle.clone(),
            &compiled_full,
            backend,
        )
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

fn stored_rules(workspace_path: &Path) -> Vec<enclave_netpolicy::rule::RawRule> {
    crate::network::policy_doc::read_doc(workspace_path)
        .expect("read")
        .expect("doc")
        .bundle
        .layers[&Layer::Workspace]
        .rules
        .clone()
}

#[test]
fn rule_add_appends_and_duplicate_ids_refuse() {
    let (state, workspace_path) = fixture_state("rule-add", "10.200.9.61");
    let bundle = raw_bundle(DefaultAction::Deny, Vec::new());
    set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect("set");
    let report = add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("web", &[], &["10.20.0.0/16"]),
    )
    .expect("add");
    assert_eq!(report["generation"], 2);
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id.as_deref(), Some("web"));

    let error = add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("web", &[], &["10.21.0.0/16"]),
    )
    .expect_err("duplicate id");
    assert!(format!("{error:#}").contains("already exists"), "{error:#}");
    assert_eq!(stored_rules(&workspace_path).len(), 1);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn rule_add_without_an_id_generates_a_stable_one() {
    let (state, workspace_path) = fixture_state("rule-genid", "10.200.9.62");
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        None,
    )
    .expect("set");
    let mut rule = allow_rule("ignored", &[], &["10.22.0.0/16"]);
    rule.id = None;
    add_netpolicy_rule(&state, "sb", "ws", rule.clone()).expect("add");
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    let generated = rules[0].id.clone().expect("generated id");
    assert!(generated.starts_with("rule-"), "{generated}");

    // A retried add offers the same id and refuses instead of duplicating.
    let error = add_netpolicy_rule(&state, "sb", "ws", rule).expect_err("retry");
    assert!(format!("{error:#}").contains(&generated), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn rule_remove_drops_by_id_and_unknown_ids_refuse() {
    let (state, workspace_path) = fixture_state("rule-rm", "10.200.9.63");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![
            allow_rule("a", &[], &["10.23.0.0/16"]),
            allow_rule("b", &[], &["10.24.0.0/16"]),
        ],
    );
    set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect("set");
    let report = remove_netpolicy_rule(&state, "sb", "ws", "a").expect("remove");
    assert_eq!(report["generation"], 2);
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id.as_deref(), Some("b"));

    let error = remove_netpolicy_rule(&state, "sb", "ws", "missing").expect_err("unknown id");
    assert!(format!("{error:#}").contains("does not exist"), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn mode_switch_rewrites_the_bundle_mode() {
    let (state, workspace_path) = fixture_state("mode", "10.200.9.64");
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        None,
    )
    .expect("set");
    let report = set_netpolicy_mode(&state, "sb", "ws", Mode::Monitor).expect("mode");
    assert_eq!(report["generation"], 2);
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("read")
        .expect("doc");
    assert_eq!(doc.bundle.mode, Mode::Monitor);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn mutations_require_a_document_and_keep_provenance() {
    let (state, _) = fixture_state("nodoc", "10.200.9.65");
    let error = add_netpolicy_rule(&state, "sb", "ws", allow_rule("a", &[], &["10.23.0.0/16"]))
        .expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );
    let error = remove_netpolicy_rule(&state, "sb", "ws", "a").expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );
    let error = set_netpolicy_mode(&state, "sb", "ws", Mode::Learn).expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );

    let (state, workspace_path) = fixture_state("prov", "10.200.9.66");
    let preset = crate::network::policy_doc::PresetRef {
        name: "git-hosts".to_string(),
        version: 1,
    };
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        Some(preset.clone()),
    )
    .expect("set");
    add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("extra", &[], &["10.25.0.0/16"]),
    )
    .expect("add");
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("read")
        .expect("doc");
    assert_eq!(doc.preset, Some(preset));
    let _ = std::fs::remove_dir_all(state);
}
