use super::*;
use crate::rule::RawRule;

fn admin() -> AdminFlags {
    AdminFlags {
        allow_suffix_wildcards: false,
    }
}

fn raw_rule(domains: &[&str]) -> RawRule {
    RawRule {
        id: None,
        action: Action::Allow,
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

fn layer_with_rules(rules: Vec<RawRule>) -> RawLayerDocument {
    RawLayerDocument {
        rules,
        ..RawLayerDocument::default()
    }
}

#[test]
fn public_suffix_wildcards_reject_everywhere() {
    // The PSL guard covers URL hosts, ceilings, and list
    // exceptions, not just rule domains: a wildcard at or above
    // a public suffix is equally overbroad wherever it appears.
    let mut url_rule = raw_rule(&[]);
    url_rule.urls = vec!["https://*.com/admin".to_string()];
    assert!(matches!(
        LayerPolicy::parse(
            layer_with_rules(vec![url_rule]),
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin(),
        ),
        Err(PolicyError::SuffixWildcard(_))
    ));
    let mut doc = layer_with_rules(Vec::new());
    doc.ceiling = Some(RawCeiling {
        domains: vec!["*.com".to_string()],
        cidrs: Vec::new(),
    });
    assert!(matches!(
        LayerPolicy::parse(doc, Layer::System, EnforcementLevel::Sni, admin()),
        Err(PolicyError::SuffixWildcard(_))
    ));
    let mut listed = layer_with_rules(Vec::new());
    listed.lists = vec![RawListReference {
        reference: "ads@1".to_string(),
        action: Action::Deny,
        exceptions: vec!["*.co.uk".to_string()],
        categories: Vec::new(),
    }];
    assert!(matches!(
        LayerPolicy::parse(listed, Layer::Workspace, EnforcementLevel::Sni, admin()),
        Err(PolicyError::SuffixWildcard(_))
    ));
    let mut ok_rule = raw_rule(&[]);
    ok_rule.urls = vec!["https://*.example.com/admin".to_string()];
    assert!(LayerPolicy::parse(
        layer_with_rules(vec![ok_rule]),
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin(),
    )
    .is_ok());
}

#[test]
fn inverted_ttl_bounds_reject() {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        LayerPolicy::parse(
            layer_with_rules(Vec::new()),
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin(),
        )
        .unwrap(),
    );
    let dns = DnsPolicy {
        min_ttl_secs: Some(3600),
        max_ttl_secs: Some(30),
        ..DnsPolicy::default()
    };
    assert!(matches!(
        Policy::assemble(
            layers.clone(),
            Mode::Enforce,
            EnforcementLevel::Sni,
            dns,
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        ),
        Err(PolicyError::InvertedTtlBounds { .. })
    ));
    let dns = DnsPolicy {
        min_ttl_secs: Some(60),
        ..DnsPolicy::default()
    };
    assert_eq!(dns.effective_min_ttl(), 60);
    assert_eq!(dns.effective_max_ttl(), DEFAULT_MAX_TTL_SECS);
    assert_eq!(
        DnsPolicy::default().effective_min_ttl(),
        DEFAULT_MIN_TTL_SECS
    );
}

fn assembled(rules: Vec<RawRule>) -> Policy {
    let layer = LayerPolicy::parse(
        layer_with_rules(rules),
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin(),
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

#[test]
fn url_projection_keeps_only_url_rules_and_drops_lists() {
    let mut server = raw_rule(&["server.test"]);
    server.id = Some("server".to_string());
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule(&[]);
    files.id = Some("files".to_string());
    files.urls = vec!["http://files.test/pub/**".to_string()];
    let policy = assembled(vec![server, files]);
    let scoped = policy.url_projection().expect("projection exists");
    let workspace = scoped.layers.get(&Layer::Workspace).unwrap();
    assert_eq!(workspace.rules.len(), 1);
    assert_eq!(workspace.rules[0].id, "files");
    assert!(workspace.lists.is_empty());
    // Mode, default, and builtins survive: the projection decides
    // like the full policy minus connection-level grant legs.
    assert_eq!(scoped.mode, Mode::Enforce);
    assert_eq!(scoped.effective_default(), policy.effective_default());

    let plain = assembled(vec![raw_rule(&["server.test"])]);
    assert!(plain.url_projection().is_none());
}

#[test]
fn public_suffix_wildcards_reject() {
    let layer = layer_with_rules(vec![raw_rule(&["*.co.uk"])]);
    assert!(LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_err());

    let layer = layer_with_rules(vec![raw_rule(&["**.github.io"])]);
    assert!(LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_err());

    let layer = layer_with_rules(vec![raw_rule(&["*.example.co.uk"])]);
    assert!(LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_ok());

    let admin_override = AdminFlags {
        allow_suffix_wildcards: true,
    };
    let layer = layer_with_rules(vec![raw_rule(&["*.co.uk"])]);
    assert!(LayerPolicy::parse(
        layer,
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin_override
    )
    .is_ok());
}

#[test]
fn structural_rules_are_rejected() {
    let ceiling_layer = RawLayerDocument {
        ceiling: Some(RawCeiling::default()),
        ..RawLayerDocument::default()
    };
    assert!(LayerPolicy::parse(
        ceiling_layer,
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin()
    )
    .is_err());

    let mut rule = raw_rule(&["example.com"]);
    rule.enforcement = Some(EnforcementLevel::Ip);
    let override_layer = layer_with_rules(vec![rule]);
    assert!(LayerPolicy::parse(
        override_layer,
        Layer::Workspace,
        EnforcementLevel::Sni,
        admin()
    )
    .is_err());

    let list_layer = RawLayerDocument {
        lists: vec![RawListReference {
            reference: "no-version-here".to_string(),
            action: Action::Deny,
            exceptions: Vec::new(),
            categories: Vec::new(),
        }],
        ..RawLayerDocument::default()
    };
    assert!(
        LayerPolicy::parse(list_layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_err()
    );
}

#[test]
fn generated_ids_and_effective_default() {
    let layer = RawLayerDocument {
        default: Some(DefaultAction::Allow),
        rules: vec![raw_rule(&["example.com"])],
        ..RawLayerDocument::default()
    };
    let parsed =
        LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).unwrap();
    assert_eq!(parsed.rules[0].id, "rule-0");

    let mut layers = BTreeMap::new();
    layers.insert(Layer::Workspace, parsed);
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
    assert_eq!(policy.effective_default(), DefaultAction::Allow);

    let empty = Policy::assemble(
        BTreeMap::new(),
        Mode::Enforce,
        EnforcementLevel::Sni,
        DnsPolicy::default(),
        ResponsePolicy::default(),
        QuicPolicy::default(),
        TlsPolicy::default(),
    )
    .unwrap();
    assert_eq!(empty.effective_default(), DefaultAction::Deny);
}

fn ingress(allow_from: &[&str], deny_from: &[&str]) -> IngressPolicy {
    IngressPolicy::parse(RawIngressPolicy {
        allow_from: allow_from.iter().map(|cidr| cidr.to_string()).collect(),
        deny_from: deny_from.iter().map(|cidr| cidr.to_string()).collect(),
        publish: Vec::new(),
    })
    .expect("valid ingress")
}

#[test]
fn ingress_deny_wins_allow_list_admits_members_empty_admits() {
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let lan: IpAddr = "10.9.8.7".parse().unwrap();
    assert!(ingress(&[], &[]).admits(loopback));
    assert!(ingress(&["127.0.0.0/8"], &[]).admits(loopback));
    assert!(!ingress(&["127.0.0.0/8"], &[]).admits(lan));
    assert!(!ingress(&[], &["127.0.0.1/32"]).admits(loopback));
    assert!(ingress(&[], &["127.0.0.1/32"]).admits(lan));
    // An explicit deny beats a covering allow.
    assert!(!ingress(&["127.0.0.0/8"], &["127.0.0.1"]).admits(loopback));
}

#[test]
fn ingress_rejects_unparsable_cidrs() {
    let raw = RawIngressPolicy {
        allow_from: vec!["999.0.0.0/8".to_string()],
        deny_from: Vec::new(),
        publish: Vec::new(),
    };
    assert!(matches!(
        IngressPolicy::parse(raw),
        Err(PolicyError::Cidr(_))
    ));
}

#[test]
fn ingress_rejects_enclavefile_publish_in_bundles() {
    let raw = RawIngressPolicy {
        allow_from: Vec::new(),
        deny_from: Vec::new(),
        publish: vec!["127.0.0.1:3001:3000/tcp".to_string()],
    };
    assert_eq!(
        IngressPolicy::parse(raw).unwrap_err(),
        PolicyError::PublishInBundle
    );
}

#[test]
fn tls_actions_fall_back_to_the_policy_default() {
    let plain = TlsPolicy::default();
    assert!(plain.is_default());
    assert_eq!(
        plain.resolve_idle_timeout(),
        std::time::Duration::from_secs(900)
    );
    let zero = TlsPolicy {
        idle_timeout_secs: Some(0),
        ..TlsPolicy::default()
    };
    assert_eq!(
        zero.resolve_idle_timeout(),
        std::time::Duration::from_secs(1)
    );
    let huge = TlsPolicy {
        idle_timeout_secs: Some(u64::MAX),
        ..TlsPolicy::default()
    };
    assert_eq!(
        huge.resolve_idle_timeout(),
        std::time::Duration::from_secs(86_400)
    );
    assert_eq!(
        plain.resolve_mismatch(DefaultAction::Deny),
        MismatchAction::Deny
    );
    assert_eq!(
        plain.resolve_mismatch(DefaultAction::Allow),
        MismatchAction::Log
    );
    assert_eq!(
        plain.resolve_unknown(DefaultAction::Deny),
        UnknownProtocol::Deny
    );
    assert_eq!(
        plain.resolve_unknown(DefaultAction::Allow),
        UnknownProtocol::Allow
    );
    let explicit = TlsPolicy {
        mismatch_action: Some(MismatchAction::Log),
        unknown_protocol: Some(UnknownProtocol::Allow),
        ..TlsPolicy::default()
    };
    assert!(!explicit.is_default());
    assert_eq!(
        explicit.resolve_mismatch(DefaultAction::Deny),
        MismatchAction::Log
    );
    assert_eq!(
        explicit.resolve_unknown(DefaultAction::Deny),
        UnknownProtocol::Allow
    );
}

#[test]
fn ingress_above_the_workspace_layer_rejects() {
    let layer = RawLayerDocument {
        ingress: RawIngressPolicy {
            allow_from: vec!["10.0.0.0/8".to_string()],
            deny_from: Vec::new(),
            publish: Vec::new(),
        },
        ..RawLayerDocument::default()
    };
    let error =
        LayerPolicy::parse(layer, Layer::System, EnforcementLevel::Sni, admin()).unwrap_err();
    assert!(matches!(
        error,
        PolicyError::IngressAboveWorkspace(Layer::System)
    ));
    let bare = RawLayerDocument::default();
    assert!(LayerPolicy::parse(bare, Layer::System, EnforcementLevel::Sni, admin()).is_ok());
}
