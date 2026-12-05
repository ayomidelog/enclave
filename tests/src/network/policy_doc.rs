use super::*;

use std::collections::BTreeMap;

use enclave_netpolicy::policy::{
    AdminFlags, DefaultAction, DnsPolicy, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};

fn raw_rule(id: &str) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: Action::Allow,
        domains: vec!["example.com".to_string()],
        urls: Vec::new(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

fn bundle(rules: Vec<RawRule>) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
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

fn workspace_dir(case: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("enclave-policy-doc-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

#[test]
fn absent_documents_read_as_none() {
    let dir = workspace_dir("absent");
    assert!(read_doc(&dir).expect("read").is_none());
    assert!(read_applied(&dir).expect("read").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stored_documents_bump_the_generation() {
    let dir = workspace_dir("gen");
    let first = store_doc(
        &dir,
        &dir,
        bundle(vec![raw_rule("a")]),
        None,
        AdminFlags::default(),
    )
    .expect("store");
    assert_eq!(first.generation, 1);
    let preset = PresetRef {
        name: "git-hosts".to_string(),
        version: 1,
    };
    let second = store_doc(
        &dir,
        &dir,
        bundle(vec![raw_rule("a"), raw_rule("b")]),
        Some(preset.clone()),
        AdminFlags::default(),
    )
    .expect("store");
    assert_eq!(second.generation, 2);
    assert_eq!(second.preset, Some(preset));
    let reread = read_doc(&dir).expect("read").expect("present");
    assert_eq!(reread.generation, 2);
    assert_eq!(reread.bundle.layers[&Layer::Workspace].rules.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_proxy_env_needs_the_knob_on_nft() {
    let dir = workspace_dir("proxy-env");
    // No document: nothing injected.
    assert!(explicit_proxy_env(&dir).is_empty());
    // Knob off: nothing injected.
    store_doc(
        &dir,
        &dir,
        bundle(vec![raw_rule("a")]),
        None,
        AdminFlags::default(),
    )
    .expect("store");
    assert!(explicit_proxy_env(&dir).is_empty());
    // Knob on (nft backend via the domain rule): six variables at the
    // in-netns listener. Without nft the backend is legacy (or refused
    // for dynamic sets), which has no listener, so nothing injects.
    let mut enabled = bundle(vec![raw_rule("a")]);
    enabled.tls.explicit_proxy = true;
    store_doc(&dir, &dir, enabled, None, AdminFlags::default()).expect("store");
    assert!(explicit_proxy_env_with(&dir, false).is_empty());
    let env = explicit_proxy_env_with(&dir, true);
    assert_eq!(env.len(), 6);
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        let value = env
            .iter()
            .find(|(name, _)| name == key)
            .expect("proxy var")
            .1
            .clone();
        assert_eq!(
            value,
            format!("http://127.0.0.1:{}", super::super::ipam::NETD_PROXY_PORT)
        );
    }
    for key in ["NO_PROXY", "no_proxy"] {
        let value = env
            .iter()
            .find(|(name, _)| name == key)
            .expect("no-proxy var")
            .1
            .clone();
        assert!(value.contains("127.0.0.1"), "{value}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_refs_resolve_against_the_store_with_categories() {
    use enclave_netpolicy::lists::ListFormat;
    let dir = workspace_dir("list-refs");
    let state = dir.join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    super::super::lists::compile_version(
        &state,
        "ads",
        ListFormat::Json,
        r#"[
        {"domain": "a.test", "category": "banners"}
    ]"#,
        false,
    )
    .expect("compile");
    let compiled_ok = |reference: &str, categories: Vec<String>| {
        let mut doc = bundle(Vec::new());
        doc.layers.get_mut(&Layer::Workspace).unwrap().lists =
            vec![enclave_netpolicy::policy::RawListReference {
                reference: reference.to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories,
            }];
        enclave_netpolicy::compiler::compile(doc, AdminFlags::default())
            .expect("compiles")
            .policy
    };
    let policy = compiled_ok("ads@1", Vec::new());
    assert!(validate_list_refs(&state, &policy).is_ok());
    let policy = compiled_ok("ads@1", vec!["banners".to_string()]);
    assert!(validate_list_refs(&state, &policy).is_ok());
    let policy = compiled_ok("ads@1", vec!["nope".to_string()]);
    assert!(validate_list_refs(&state, &policy).is_err());
    let policy = compiled_ok("ads@9", Vec::new());
    assert!(validate_list_refs(&state, &policy).is_err());
    let policy = compiled_ok("missing@1", Vec::new());
    assert!(validate_list_refs(&state, &policy).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validation_rejects_future_phases_and_bad_bundles() {
    let admin = AdminFlags::default();
    // System layers belong to N5.
    let mut system = bundle(vec![raw_rule("a")]);
    system.layers.insert(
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
    assert!(validate_for_apply(&system, admin, None).is_err());
    // Lists validate by shape (references resolve at apply).
    let mut listed = bundle(vec![raw_rule("a")]);
    listed.layers.get_mut(&Layer::Workspace).unwrap().lists =
        vec![enclave_netpolicy::policy::RawListReference {
            reference: "ads@latest".to_string(),
            action: Action::Deny,
            exceptions: Vec::new(),
            categories: Vec::new(),
        }];
    assert!(validate_for_apply(&listed, admin, None).is_ok());
    listed.layers.get_mut(&Layer::Workspace).unwrap().lists =
        vec![enclave_netpolicy::policy::RawListReference {
            reference: "no-version-here".to_string(),
            action: Action::Deny,
            exceptions: Vec::new(),
            categories: Vec::new(),
        }];
    assert!(validate_for_apply(&listed, admin, None).is_err());
    // Temporary rules arrived with N3-H: expiry passes validation
    // and the engine enforces the lapse.
    let mut expiring = raw_rule("a");
    expiring.expires_at = Some("2030-01-01T00:00:00Z".to_string());
    assert!(validate_for_apply(&bundle(vec![expiring]), admin, None).is_ok());
    // The default sinkhole is proxy-served, so it needs SNI level;
    // an explicit address works anywhere.
    let mut sinkhole = bundle(vec![raw_rule("a")]);
    sinkhole.dns.on_deny = enclave_netpolicy::policy::OnDeny::Sinkhole;
    assert!(validate_for_apply(&sinkhole, admin, None).is_err());
    sinkhole.enforcement = enclave_netpolicy::rule::EnforcementLevel::Sni;
    assert!(validate_for_apply(&sinkhole, admin, None).is_ok());
    let mut owned = bundle(vec![raw_rule("a")]);
    owned.dns.on_deny = enclave_netpolicy::policy::OnDeny::Sinkhole;
    owned.dns.sinkhole_address = Some("10.9.9.9".parse().unwrap());
    assert!(validate_for_apply(&owned, admin, None).is_ok());
    // Upstream loops back into netd.
    let mut looping = bundle(vec![raw_rule("a")]);
    looping.dns.upstream = vec![super::super::ipam::NETD_IP.parse().unwrap()];
    assert!(validate_for_apply(&looping, admin, None).is_err());
    // Uncompilable bundles fail.
    let mut bad = raw_rule("a");
    bad.domains = vec!["*.com".to_string()];
    assert!(validate_for_apply(&bundle(vec![bad]), admin, None).is_err());
    // The sound bundle passes.
    assert!(validate_for_apply(&bundle(vec![raw_rule("a")]), admin, None).is_ok());
    // Profiles need a store to expand against: offline validation
    // rejects them, store validation expands them.
    let mut profiled = bundle(vec![raw_rule("a")]);
    profiled
        .layers
        .get_mut(&Layer::Workspace)
        .expect("workspace")
        .profiles
        .push("strict".to_string());
    assert!(validate_for_apply(&profiled, admin, None).is_err());
    let dir = workspace_dir("profiles");
    crate::network::profiles::write_profile(
        &dir,
        "strict",
        &crate::network::profiles::ProfileDoc {
            name: "strict".to_string(),
            description: String::new(),
            lists: Vec::new(),
        },
    )
    .expect("profile");
    assert!(validate_for_apply(&profiled, admin, Some(&dir)).is_ok());
    profiled
        .layers
        .get_mut(&Layer::Workspace)
        .expect("workspace")
        .profiles
        .push("missing".to_string());
    assert!(validate_for_apply(&profiled, admin, Some(&dir)).is_err());
    let _ = std::fs::remove_dir_all(&dir);
    // Interception exclusions validate at store: exact and suffix
    // patterns pass, garbage fails before it can reach netd.
    let mut excluded = bundle(vec![raw_rule("a")]);
    excluded.tls.no_intercept = vec!["pinned.test".to_string(), "*.fragile.test".to_string()];
    assert!(validate_for_apply(&excluded, admin, None).is_ok());
    excluded.tls.no_intercept = vec!["not a host!!".to_string()];
    assert!(validate_for_apply(&excluded, admin, None).is_err());
}

#[test]
fn clearing_removes_both_files() {
    let dir = workspace_dir("clear");
    store_doc(
        &dir,
        &dir,
        bundle(vec![raw_rule("a")]),
        None,
        AdminFlags::default(),
    )
    .expect("store");
    write_applied(
        &dir,
        &AppliedPolicy {
            generation: 1,
            bundle_digest: "abc".to_string(),
            ruleset_digest: "def".to_string(),
            rule_ids: vec!["a".to_string()],
            list_ids: Vec::new(),
            mode: Mode::Enforce,
            backend: AppliedBackend::Nft,
            applied_at: "2026-01-01T00:00:00Z".to_string(),
        },
    )
    .expect("applied");
    assert!(read_applied(&dir).expect("read").is_some());
    let cleared = clear_doc(&dir).expect("clear").expect("was present");
    assert_eq!(cleared.generation, 1);
    assert!(read_doc(&dir).expect("read").is_none());
    assert!(read_applied(&dir).expect("read").is_none());
    assert!(clear_doc(&dir).expect("clear again").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn backend_selection_prefers_nft_and_refuses_dynamic_on_legacy() {
    let domains = bundle(vec![raw_rule("a")]);
    let mut cidrs = raw_rule("c");
    cidrs.domains.clear();
    cidrs.cidrs = vec!["10.0.0.0/8".to_string()];
    let cidrs = bundle(vec![cidrs]);
    assert_eq!(
        select_backend_with(true, &domains).expect("nft"),
        AppliedBackend::Nft
    );
    assert_eq!(
        select_backend_with(false, &cidrs).expect("legacy"),
        AppliedBackend::Legacy
    );
    assert!(select_backend_with(false, &domains).is_err());
}

#[test]
fn dynamic_sets_follow_domain_and_url_matchers() {
    assert!(needs_dynamic_sets(&bundle(vec![raw_rule("a")])));
    let mut cidrs = raw_rule("c");
    cidrs.domains.clear();
    cidrs.cidrs = vec!["10.0.0.0/8".to_string()];
    assert!(!needs_dynamic_sets(&bundle(vec![cidrs])));
    let mut urls = raw_rule("u");
    urls.domains.clear();
    urls.urls = vec!["https://example.com/a/**".to_string()];
    assert!(needs_dynamic_sets(&bundle(vec![urls])));
}

#[test]
fn resolve_preset_stamps_the_shipping_version() {
    let (resolved, provenance) = resolve_preset("git-hosts").expect("known preset");
    assert_eq!(provenance.name, "git-hosts");
    assert_eq!(
        provenance.version,
        enclave_netpolicy::preset::GIT_HOSTS_VERSION
    );
    let direct = enclave_netpolicy::preset::preset("git-hosts").expect("direct");
    assert_eq!(
        serde_json::to_value(&resolved).expect("json"),
        serde_json::to_value((direct.bundle)()).expect("json"),
    );
}

#[test]
fn resolve_preset_names_the_known() {
    let error = resolve_preset("nope").expect_err("unknown preset");
    let message = format!("{error:#}");
    assert!(message.contains("package-registries"), "{message}");
    assert!(message.contains("git-hosts"), "{message}");
}

#[test]
fn drift_compares_recorded_against_shipping() {
    let doc = PolicyDocument {
        bundle: bundle(vec![raw_rule("a")]),
        preset: None,
        generation: 1,
    };
    assert!(preset_drift(&doc).is_none());

    let current = enclave_netpolicy::preset::preset("none").expect("preset");
    let fresh = PolicyDocument {
        preset: Some(PresetRef {
            name: "none".to_string(),
            version: current.version,
        }),
        ..doc.clone()
    };
    assert!(preset_drift(&fresh).is_none());

    let stale = PolicyDocument {
        preset: Some(PresetRef {
            name: "none".to_string(),
            version: current.version.saturating_add(100),
        }),
        ..doc.clone()
    };
    assert_eq!(
        preset_drift(&stale),
        Some(PresetDrift {
            name: "none".to_string(),
            applied_version: current.version.saturating_add(100),
            current_version: Some(current.version),
        })
    );

    let removed = PolicyDocument {
        preset: Some(PresetRef {
            name: "retired".to_string(),
            version: 3,
        }),
        ..doc
    };
    assert_eq!(
        preset_drift(&removed),
        Some(PresetDrift {
            name: "retired".to_string(),
            applied_version: 3,
            current_version: None,
        })
    );
}
