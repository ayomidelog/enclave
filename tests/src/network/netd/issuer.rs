use super::*;

#[test]
fn bundle_url_hosts_collects_interceptable_bases() {
    use enclave_netpolicy::policy::{
        DefaultAction, DnsPolicy, Layer, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
        ResponsePolicy, TlsPolicy,
    };
    use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
    use std::collections::BTreeMap;

    let rule = |urls: &[&str]| RawRule {
        id: None,
        action: Action::Allow,
        domains: Vec::new(),
        urls: urls.iter().map(|url| url.to_string()).collect(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    };
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: vec![
                rule(&["https://git.example.com/org/**"]),
                rule(&["http://plain.example.com/**"]),
                rule(&["*://cdn.example.com/a/**", "not a url at all"]),
                rule(&["https://*.wild.example.com/**"]),
            ],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    let bundle = RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    // https and any-scheme hosts as bases (wildcards constrain to
    // their base); plain http never takes a leaf; garbage skips.
    assert_eq!(
        bundle_url_hosts(&bundle),
        vec![
            "cdn.example.com".to_string(),
            "git.example.com".to_string(),
            "wild.example.com".to_string(),
        ]
    );
}

#[test]
fn issuer_unions_split_projects_and_share_snapshots() {
    let mut gate = InsertionGate::new();
    gate.set_applied(
        "10.200.0.2".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: Vec::new(),
            list_ids: Vec::new(),
            url_hosts: vec![
                "a.example.com".to_string(),
                "shared.example.com".to_string(),
            ],
            project: "agents".to_string(),
            netns: None,
        },
    );
    gate.set_applied(
        "10.200.0.3".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: Vec::new(),
            list_ids: Vec::new(),
            url_hosts: vec!["b.example.com".to_string()],
            project: "default".to_string(),
            netns: None,
        },
    );
    gate.snapshots.insert(
        ("ads".to_string(), "3".to_string()),
        vec![
            "shared.example.com".to_string(),
            "c.example.com".to_string(),
        ],
    );
    let unions = gate.issuer_unions();
    assert_eq!(
        unions.get("agents").cloned().unwrap_or_default(),
        vec![
            "a.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
    assert_eq!(
        unions.get("default").cloned().unwrap_or_default(),
        vec![
            "b.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
    gate.clear("10.200.0.2".parse().unwrap());
    let unions = gate.issuer_unions();
    assert!(!unions.contains_key("agents"));
    assert_eq!(
        unions.get("default").cloned().unwrap_or_default(),
        vec![
            "b.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
}

#[test]
fn snapshot_url_hosts_reads_compiled_files() {
    use enclave_netpolicy::lists::{parse, snapshot, ListFormat};
    let dir = temp_dir("snaphosts");
    let parsed = parse::parse(
        ListFormat::Url,
        "https://git.example.com/org/**\nhttp://plain.example.com/**\n",
        true,
    )
    .expect("parses");
    let bytes = snapshot::save(&parsed.entries).expect("saves");
    let path = dir.join("list.snap");
    std::fs::write(&path, &bytes).expect("write");
    assert_eq!(
        snapshot_url_hosts(&path),
        vec!["git.example.com".to_string()]
    );
    assert!(snapshot_url_hosts(&dir.join("missing")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
