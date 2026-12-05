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
