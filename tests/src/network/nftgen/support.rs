use super::*;

pub(crate) fn raw_rule(id: &str, action: Action, domains: &[&str], cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: cidrs.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

pub(crate) fn bundle(mode: Mode, default: DefaultAction, rules: Vec<RawRule>) -> RawPolicyBundle {
    bundle_full(
        mode,
        default,
        rules,
        DnsPolicy::default(),
        ResponsePolicy::default(),
    )
}

pub(crate) fn bundle_full(
    mode: Mode,
    default: DefaultAction,
    rules: Vec<RawRule>,
    dns: DnsPolicy,
    response: ResponsePolicy,
) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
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
        mode,
        enforcement: EnforcementLevel::Ip,
        dns,
        response,
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    }
}

pub(crate) fn compiled(bundle: RawPolicyBundle) -> Policy {
    compile(bundle, AdminFlags::default())
        .expect("test bundle compiles")
        .policy
}

pub(crate) fn input(policy: &Policy) -> GenInput<'_> {
    GenInput {
        policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: false,
        host_local_allowed: false,
    }
}

pub(crate) fn line_index(script: &str, needle: &str) -> usize {
    script
        .find(needle)
        .unwrap_or_else(|| panic!("{needle} missing from:\n{script}"))
}

pub(crate) fn raw_url_rule(id: &str, action: Action, urls: &[&str]) -> RawRule {
    let mut rule = raw_rule(id, action, &[], &[]);
    rule.urls = urls.iter().map(ToString::to_string).collect();
    rule
}
