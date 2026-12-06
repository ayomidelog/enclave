use super::*;

use std::collections::BTreeMap;

use enclave_netpolicy::policy::{
    AdminFlags, DnsPolicy, LayerPolicy, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
    ResponsePolicy, TlsPolicy,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};

fn raw_rule(id: &str, action: Action, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action,
        domains: domains.iter().map(ToString::to_string).collect(),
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

fn layer_doc(rules: Vec<RawRule>) -> RawLayerDocument {
    RawLayerDocument {
        default: None,
        rules,
        lists: Vec::new(),
        profiles: Vec::new(),
        ceiling: None,
        ingress: RawIngressPolicy::default(),
    }
}

fn state_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-layers-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn system_store_round_trips_with_generations() {
    let dir = state_dir("roundtrip");
    assert!(read_system(&dir).expect("read empty").is_none());
    let first = store_system(
        &dir,
        layer_doc(vec![raw_rule("a", Action::Deny, &["evil.test"])]),
    )
    .expect("store");
    assert_eq!(first.generation, 1);
    let second = store_system(
        &dir,
        layer_doc(vec![raw_rule("b", Action::Deny, &["bad.test"])]),
    )
    .expect("restate");
    assert_eq!(second.generation, 2);
    let read = read_system(&dir).expect("read").expect("present");
    assert_eq!(read.generation, 2);
    assert_eq!(read.layer.rules.len(), 1);
    assert_eq!(read.layer.rules[0].id.as_deref(), Some("b"));
    let cleared = clear_system(&dir).expect("clear");
    assert_eq!(cleared.map(|doc| doc.generation), Some(2));
    assert!(read_system(&dir).expect("read cleared").is_none());
    assert!(clear_system(&dir).expect("reclear").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn system_validation_rejects_garbage_and_accepts_shape() {
    assert!(validate_system(&layer_doc(vec![raw_rule(
        "a",
        Action::Deny,
        &["evil.test"]
    )]))
    .is_ok());
    let mut bad = raw_rule("a", Action::Deny, &[]);
    bad.domains = vec!["*.com".to_string()];
    assert!(validate_system(&layer_doc(vec![bad])).is_err());
}

#[test]
fn merge_inserts_the_stored_layer_and_nothing_without_one() {
    let dir = state_dir("merge");
    let mut bundle = RawPolicyBundle {
        layers: BTreeMap::from([(
            Layer::Workspace,
            layer_doc(vec![raw_rule("w", Action::Allow, &["svc.test"])]),
        )]),
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    merge_system(&dir, &mut bundle).expect("merge empty");
    assert!(!bundle.layers.contains_key(&Layer::System));
    store_system(
        &dir,
        layer_doc(vec![raw_rule("s", Action::Deny, &["evil.test"])]),
    )
    .expect("store");
    merge_system(&dir, &mut bundle).expect("merge stored");
    let system = bundle.layers.get(&Layer::System).expect("system merged");
    assert_eq!(system.rules.len(), 1);
    assert_eq!(system.rules[0].id.as_deref(), Some("s"));
    // The workspace layer survives beside it, and the merged bundle
    // compiles with deny-anywhere-first authority intact.
    assert!(bundle.layers.contains_key(&Layer::Workspace));
    let policy = enclave_netpolicy::compiler::compile(bundle, AdminFlags::default())
        .expect("merged compiles")
        .policy;
    assert!(policy.layers.contains_key(&Layer::System));
    assert!(policy.layers.contains_key(&Layer::Workspace));
    let parsed = LayerPolicy::parse(
        layer_doc(vec![raw_rule("s", Action::Deny, &["evil.test"])]),
        Layer::System,
        EnforcementLevel::Sni,
        AdminFlags::default(),
    )
    .expect("system parses");
    assert_eq!(parsed.rules.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn system_deny_beats_workspace_allow() {
    // Authority lock: deny-anywhere-first across layers, so a system
    // deny governs even when the workspace allows the same name.
    let layers = BTreeMap::from([
        (
            Layer::System,
            LayerPolicy::parse(
                layer_doc(vec![raw_rule("sys-deny", Action::Deny, &["svc.test"])]),
                Layer::System,
                EnforcementLevel::Sni,
                AdminFlags::default(),
            )
            .expect("system parses"),
        ),
        (
            Layer::Workspace,
            LayerPolicy::parse(
                layer_doc(vec![raw_rule("ws-allow", Action::Allow, &["svc.test"])]),
                Layer::Workspace,
                EnforcementLevel::Sni,
                AdminFlags::default(),
            )
            .expect("workspace parses"),
        ),
    ]);
    let policy = enclave_netpolicy::policy::Policy::assemble(
        layers,
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .expect("assembles");
    let ctx =
        enclave_netpolicy::decide::request_ctx("svc.test", None, None, None, None).expect("ctx");
    let decision =
        enclave_netpolicy::decide::decide(&policy, &ctx, &enclave_netpolicy::decide::EmptyLists);
    assert_eq!(decision.verdict, enclave_netpolicy::decide::Verdict::Deny);
    assert_eq!(decision.terminal.rule_id, "sys-deny");
    assert_eq!(decision.terminal.layer, Some(Layer::System));
}

#[test]
fn project_store_round_trips_per_project() {
    let dir = state_dir("project");
    assert!(read_project(&dir, "agents").expect("read empty").is_none());
    let stored = store_project(
        &dir,
        "agents",
        layer_doc(vec![raw_rule("p", Action::Deny, &["evil.test"])]),
    )
    .expect("stores");
    assert_eq!(stored.generation, 1);
    let other = store_project(&dir, "other", layer_doc(Vec::new())).expect("stores other");
    assert_eq!(other.generation, 1);
    let read = read_project(&dir, "agents")
        .expect("reads")
        .expect("present");
    assert_eq!(read.layer.rules.len(), 1);
    assert!(clear_project(&dir, "agents").expect("clears").is_some());
    assert!(read_project(&dir, "agents").expect("reads").is_none());
    assert!(read_project(&dir, "other").expect("reads").is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merge_governance_orders_system_project_template() {
    use enclave_netpolicy::compiler::RawPolicyBundle;
    use enclave_netpolicy::policy::Mode;
    let dir = state_dir("merge-gov");
    store_system(
        &dir,
        layer_doc(vec![raw_rule("s", Action::Deny, &["sys.test"])]),
    )
    .expect("stores system");
    store_project(
        &dir,
        "agents",
        layer_doc(vec![raw_rule("p", Action::Deny, &["proj.test"])]),
    )
    .expect("stores project");
    let mut bundle = RawPolicyBundle {
        layers: [(Layer::Workspace, layer_doc(Vec::new()))]
            .into_iter()
            .collect(),
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    let template = layer_doc(vec![raw_rule("t", Action::Deny, &["tmpl.test"])]);
    merge_governance(&dir, &mut bundle, "agents", Some(&template)).expect("merges");
    assert!(bundle.layers.contains_key(&Layer::System));
    assert!(bundle.layers.contains_key(&Layer::Project));
    assert!(bundle.layers.contains_key(&Layer::Template));
    // Another project's layer does not leak in.
    let mut bundle = RawPolicyBundle {
        layers: [(Layer::Workspace, layer_doc(Vec::new()))]
            .into_iter()
            .collect(),
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    merge_governance(&dir, &mut bundle, "other", None).expect("merges");
    assert!(bundle.layers.contains_key(&Layer::System));
    assert!(!bundle.layers.contains_key(&Layer::Project));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guard restoring a cleared actor even when assertions panic.
struct ActorGuard;
impl ActorGuard {
    fn set(uid: u32) -> Self {
        crate::operation::set_actor(Some(uid));
        ActorGuard
    }
}
impl Drop for ActorGuard {
    fn drop(&mut self) {
        crate::operation::set_actor(None);
    }
}

#[test]
fn system_approval_is_two_person_once_multi_user() {
    let dir = state_dir("approval");
    std::fs::create_dir_all(&dir).expect("state dir");
    // No members: single-user box, approval skipped.
    require_system_approval(&dir, &serde_json::json!({})).expect("single-user skips");
    std::fs::write(
        dir.join("projects.json"),
        serde_json::json!({
            "version": 1,
            "projects": {
                "default": {
                    "name": "default",
                    "created_at": "2026-01-01T00:00:00Z",
                    "members": {"1": "admin", "2": "operator"},
                },
            },
        })
        .to_string(),
    )
    .expect("writes catalog");
    require_system_approval(&dir, &serde_json::json!({})).expect_err("approval required");
    // Non-admin approvers and self-approval refuse.
    let _actor = ActorGuard::set(2);
    require_system_approval(&dir, &serde_json::json!({"approved_by": 2}))
        .expect_err("non-admin refuses");
    drop(_actor);
    let _actor = ActorGuard::set(1);
    require_system_approval(&dir, &serde_json::json!({"approved_by": 1}))
        .expect_err("self-approval refuses");
    drop(_actor);
    let _actor = ActorGuard::set(2);
    require_system_approval(&dir, &serde_json::json!({"approved_by": 1})).expect("admin approves");
    let _ = std::fs::remove_dir_all(&dir);
}
