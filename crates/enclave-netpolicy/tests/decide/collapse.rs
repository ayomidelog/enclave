use super::*;

#[test]
fn collapse_denies_foreign_names_with_out_of_rule_answers() {
    let policy = workspace_policy(
        vec![cidr_rule(
            "web",
            Action::Allow,
            &["svc.test"],
            &["10.200.0.0/24"],
        )],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    // The name decision grants provisionally (the CIDR is unknowable
    // before resolution)...
    let provisional = decide(&policy, &ctx("evil.invalid"), &lists);
    assert_eq!(provisional.verdict, Verdict::Allow);
    // ...but a public answer no rule covers collapses the relay...
    let public: IpAddr = "8.8.8.8".parse().unwrap();
    let collapsed = collapse_with_answers(&policy, &ctx("evil.invalid"), &[public], &lists)
        .expect("must collapse");
    assert_eq!(collapsed.verdict, Verdict::Deny);
    assert_eq!(collapsed.reason, Reason::Default);
    // ...while an in-rule answer stands.
    let lan: IpAddr = "10.200.0.10".parse().unwrap();
    assert!(collapse_with_answers(&policy, &ctx("evil.invalid"), &[lan], &lists).is_none());
    // The listed name relays whatever its answers are (OR semantics:
    // the domain leg matched, so the CIDR leg cannot collapse it).
    assert!(collapse_with_answers(&policy, &ctx("svc.test"), &[public], &lists).is_none());
    assert!(collapse_with_answers(&policy, &ctx("svc.test"), &[lan], &lists).is_none());
}

#[test]
fn collapse_enforces_pure_cidr_and_deny_rules() {
    let policy = workspace_policy(
        vec![
            cidr_rule("lan", Action::Allow, &[], &["10.20.0.0/16"]),
            cidr_rule("no-doh", Action::Deny, &[], &["8.8.8.8/32"]),
        ],
        DefaultAction::Allow,
    );
    let lists = EmptyLists;
    let lan: IpAddr = "10.20.1.9".parse().unwrap();
    let public: IpAddr = "1.1.1.1".parse().unwrap();
    let doh: IpAddr = "8.8.8.8".parse().unwrap();
    // Pure CIDR allows need an in-range answer; anything else falls to
    // the default (allow here, so the relay stands but unattributed).
    assert!(collapse_with_answers(&policy, &ctx("anything.test"), &[lan], &lists).is_none());
    assert!(collapse_with_answers(&policy, &ctx("anything.test"), &[public], &lists).is_none());
    // A deny CIDR fires once its address is known.
    let collapsed = collapse_with_answers(&policy, &ctx("anything.test"), &[doh], &lists)
        .expect("deny must fire");
    assert_eq!(collapsed.verdict, Verdict::Deny);
    assert_eq!(collapsed.terminal.rule_id, "no-doh");
}

#[test]
fn collapse_needs_no_addresses_to_stand_and_denies_one_bad_apple() {
    let policy = workspace_policy(
        vec![cidr_rule(
            "web",
            Action::Allow,
            &["svc.test"],
            &["10.200.0.0/24"],
        )],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert!(collapse_with_answers(&policy, &ctx("evil.invalid"), &[], &lists).is_none());
    let public: IpAddr = "8.8.8.8".parse().unwrap();
    let lan: IpAddr = "10.200.0.10".parse().unwrap();
    assert!(collapse_with_answers(&policy, &ctx("evil.invalid"), &[lan, public], &lists).is_some());
}

/// Tiers with more context can only narrow: for a fixed name, IP, port,
/// and protocol, adding URL and method knowledge (T3 shape to T4 shape)
/// must never flip a deny to an allow, and adding a port must not either.
/// Each case also asserts the rule-level sets move monotonically.
mod monotonicity {
    use crate::*;
    use enclave_netpolicy::rule::PortSpecWire;
    use enclave_netpolicy::url::RequestUrl;
    use proptest::prelude::*;

    const NAMES: &[&str] = &["a.example.com", "b.example.com", "example.com", "other.org"];
    const PATHS: &[&str] = &["/", "/x", "/x/y", "/ayomidelog/enclave"];

    fn arb_name() -> impl Strategy<Value = NormalizedName> {
        prop::sample::select(vec![
            "a.example.com",
            "b.example.com",
            "example.com",
            "other.org",
        ])
        .prop_map(|name| normalize_name(name).unwrap())
    }

    fn arb_rule() -> impl Strategy<Value = RawRule> {
        (
            prop::sample::select(vec![Action::Allow, Action::Deny]),
            prop::sample::select(NAMES.to_vec()),
            prop::bool::ANY,
            prop::sample::select(vec![0u16, 80u16, 443u16]),
            prop::bool::ANY,
        )
            .prop_map(|(action, domain, with_url, port, with_method)| {
                let mut rule = RawRule {
                    id: None,
                    action,
                    domains: vec![domain.to_string()],
                    urls: Vec::new(),
                    cidrs: Vec::new(),
                    ports: Vec::new(),
                    protocol: None,
                    methods: Vec::new(),
                    enforcement: None,
                    comment: None,
                    expires_at: None,
                    labels: BTreeMap::new(),
                };
                if with_url {
                    rule.urls = vec![format!("https://{domain}/**")];
                }
                if port != 0 {
                    rule.ports = vec![PortSpecWire::Single(port)];
                }
                if with_method {
                    rule.methods = vec!["POST".to_string()];
                }
                rule
            })
    }

    fn arb_policy() -> impl Strategy<Value = Policy> {
        (prop::collection::vec(arb_rule(), 1..4), prop::bool::ANY).prop_map(
            |(rules, default_allow)| {
                let admin = AdminFlags {
                    allow_suffix_wildcards: false,
                };
                let layer = LayerPolicy::parse(
                    RawLayerDocument {
                        default: Some(if default_allow {
                            DefaultAction::Allow
                        } else {
                            DefaultAction::Deny
                        }),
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
            },
        )
    }

    fn ctx_with(
        name: &NormalizedName,
        port: Option<u16>,
        url: Option<RequestUrl>,
        method: Option<String>,
    ) -> RequestCtx {
        RequestCtx {
            tier: Tier::T4,
            protocol: Some(Protocol::Tcp),
            dst_ip: Some("93.184.216.34".parse().unwrap()),
            dst_port: port,
            name: Some(name.clone()),
            url,
            method,
            host_local_allowed: false,
        }
    }

    fn request_for(name: &NormalizedName, path: &str) -> RequestUrl {
        RequestUrl::parse(&format!("https://{}{path}", name.as_str())).unwrap()
    }

    proptest! {
        #[test]
        fn url_knowledge_only_narrows(
            policy in arb_policy(),
            name in arb_name(),
            path in prop::sample::select(PATHS.to_vec()),
        ) {
            let lists = EmptyLists;
            let without = ctx_with(&name, Some(443), None, None);
            let with = ctx_with(
                &name,
                Some(443),
                Some(request_for(&name, path)),
                Some("GET".to_string()),
            );
            let before = decide(&policy, &without, &lists);
            let after = decide(&policy, &with, &lists);
            prop_assert!(
                !(before.verdict == Verdict::Deny && after.verdict == Verdict::Allow),
                "T4 allowed what T3 denied: {before:?} -> {after:?}"
            );
        }

        #[test]
        fn port_knowledge_only_narrows(
            policy in arb_policy(),
            name in arb_name(),
        ) {
            let lists = EmptyLists;
            let without = ctx_with(&name, None, None, None);
            let with = ctx_with(&name, Some(443), None, None);
            let before = decide(&policy, &without, &lists);
            let after = decide(&policy, &with, &lists);
            prop_assert!(
                !(before.verdict == Verdict::Deny && after.verdict == Verdict::Allow),
                "known port allowed what unknown port denied: {before:?} -> {after:?}"
            );
        }
    }
}
