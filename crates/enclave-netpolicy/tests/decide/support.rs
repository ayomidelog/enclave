use super::*;

pub(crate) fn ctx(name: &str) -> RequestCtx {
    RequestCtx {
        tier: Tier::T2,
        protocol: None,
        dst_ip: None,
        dst_port: None,
        name: Some(normalize_name(name).unwrap()),
        url: None,
        method: None,
        host_local_allowed: false,
    }
}

pub(crate) fn workspace_policy(rules: Vec<RawRule>, default: DefaultAction) -> Policy {
    let admin = AdminFlags {
        allow_suffix_wildcards: false,
    };
    let layer = LayerPolicy::parse(
        RawLayerDocument {
            default: Some(default),
            rules,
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
    layers.insert(Layer::Workspace, layer);
    Policy::assemble(
        layers,
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .unwrap()
}

pub(crate) fn layered_policy(
    entries: Vec<(Layer, Vec<RawRule>)>,
    default: DefaultAction,
) -> Policy {
    let mut layers = BTreeMap::new();
    for (layer, rules) in entries {
        let parsed = LayerPolicy::parse(
            RawLayerDocument {
                default: Some(default),
                rules,
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
            layer,
            EnforcementLevel::Sni,
            admin(),
        )
        .unwrap();
        layers.insert(layer, parsed);
    }
    Policy::assemble(
        layers,
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .unwrap()
}

pub(crate) fn admin() -> AdminFlags {
    AdminFlags {
        allow_suffix_wildcards: false,
    }
}

pub(crate) fn raw_rule(id: &str, action: Action, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action,
        domains: domains.iter().map(|domain| domain.to_string()).collect(),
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

pub(crate) fn cidr_rule(id: &str, action: Action, domains: &[&str], cidrs: &[&str]) -> RawRule {
    let mut rule = raw_rule(id, action, domains);
    rule.cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
    rule
}
