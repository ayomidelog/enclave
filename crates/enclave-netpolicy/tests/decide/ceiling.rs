use super::*;

#[test]
fn system_deny_and_ceiling_beat_workspace_allow() {
    use enclave_netpolicy::policy::{AdminFlags, LayerPolicy, RawCeiling, RawLayerDocument};

    let admin = AdminFlags {
        allow_suffix_wildcards: false,
    };
    let system = LayerPolicy::parse(
        RawLayerDocument {
            default: None,
            rules: vec![raw_rule("corp-deny", Action::Deny, &["**.evil.example"])],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: Some(RawCeiling {
                domains: vec!["**.example.com".to_string()],
                cidrs: Vec::new(),
            }),
            ingress: RawIngressPolicy::default(),
        },
        Layer::System,
        EnforcementLevel::Sni,
        admin,
    )
    .unwrap();
    let workspace = LayerPolicy::parse(
        RawLayerDocument {
            default: Some(DefaultAction::Allow),
            rules: vec![raw_rule("wide-allow", Action::Allow, &["**.other.org"])],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin,
    )
    .unwrap();
    let mut layers = BTreeMap::new();
    layers.insert(Layer::System, system);
    layers.insert(Layer::Workspace, workspace);
    let policy = Policy::assemble(
        layers,
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .unwrap();
    let lists = EmptyLists;

    let denied = decide(&policy, &ctx("x.evil.example"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "corp-deny");
    assert_eq!(denied.terminal.layer, Some(Layer::System));

    let ceilinged = decide(&policy, &ctx("x.other.org"), &lists);
    assert_eq!(ceilinged.verdict, Verdict::Deny);
    assert_eq!(ceilinged.reason, Reason::Ceiling);
}

#[test]
fn ceiling_unknown_parts_cannot_condemn() {
    use enclave_netpolicy::policy::{AdminFlags, LayerPolicy, RawCeiling, RawLayerDocument};

    // CIDR-only ceiling: a name-only context proves nothing, so
    // the verdict must stay allow-through and narrow only once
    // the IP is known. Denying early would flip Deny→Allow.
    let admin = AdminFlags {
        allow_suffix_wildcards: false,
    };
    let system = LayerPolicy::parse(
        RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: Some(RawCeiling {
                domains: Vec::new(),
                cidrs: vec!["10.0.0.0/8".to_string()],
            }),
            ingress: RawIngressPolicy::default(),
        },
        Layer::System,
        EnforcementLevel::Sni,
        admin,
    )
    .unwrap();
    let workspace = LayerPolicy::parse(
        RawLayerDocument {
            default: Some(DefaultAction::Allow),
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin,
    )
    .unwrap();
    let mut layers = BTreeMap::new();
    layers.insert(Layer::System, system);
    layers.insert(Layer::Workspace, workspace);
    let policy = Policy::assemble(
        layers,
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .unwrap();
    let lists = EmptyLists;

    let early = decide(&policy, &ctx("anything.test"), &lists);
    assert_eq!(early.verdict, Verdict::Allow);

    let mut full = ctx("anything.test");
    full.dst_ip = Some("192.0.2.9".parse().unwrap());
    let narrowed = decide(&policy, &full, &lists);
    assert_eq!(narrowed.verdict, Verdict::Deny);
    assert_eq!(narrowed.reason, Reason::Ceiling);

    let mut inside = ctx("anything.test");
    inside.dst_ip = Some("10.9.9.9".parse().unwrap());
    assert_eq!(decide(&policy, &inside, &lists).verdict, Verdict::Allow);
}
