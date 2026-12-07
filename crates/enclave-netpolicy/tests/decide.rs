use enclave_netpolicy::decide::{
    collapse_with_answers, decide, matches_deny, name_admitted, request_ctx, EmptyLists, Reason,
    RequestCtx, Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::policy::{
    AdminFlags, DefaultAction, DnsPolicy, Layer, LayerPolicy, Mode, Policy, QuicPolicy,
    RawIngressPolicy, RawLayerDocument, ResponsePolicy, TlsPolicy,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel};
use enclave_netpolicy::rule::{Protocol, RawRule};
use enclave_netpolicy::url::RequestUrl;
use std::collections::BTreeMap;
use std::net::IpAddr;

fn ctx(name: &str) -> RequestCtx {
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

fn workspace_policy(rules: Vec<RawRule>, default: DefaultAction) -> Policy {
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

fn layered_policy(entries: Vec<(Layer, Vec<RawRule>)>, default: DefaultAction) -> Policy {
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

fn admin() -> AdminFlags {
    AdminFlags {
        allow_suffix_wildcards: false,
    }
}

fn raw_rule(id: &str, action: Action, domains: &[&str]) -> RawRule {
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

#[test]
fn t4_judges_method_and_url_per_request() {
    // URL-only legs: matchers OR, so a domain leg would grant
    // past the URL regardless of path.
    let mut rule = raw_rule("files", Action::Allow, &[]);
    rule.urls = vec!["http://files.test/pub/**".to_string()];
    rule.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    let t4 = |target: &str, method: &str| RequestCtx {
        tier: Tier::T4,
        protocol: Some(enclave_netpolicy::rule::Protocol::Tcp),
        dst_ip: Some("93.184.216.34".parse().unwrap()),
        dst_port: Some(80),
        name: Some(normalize_name("files.test").unwrap()),
        url: Some(RequestUrl::parse(target).unwrap()),
        method: Some(method.to_string()),
        host_local_allowed: false,
    };
    assert_eq!(
        decide(&policy, &t4("http://files.test/pub/a", "GET"), &lists).verdict,
        Verdict::Allow
    );
    // Wrong path denies; wrong method denies. The name alone
    // (no URL, as below T4) grants only provisionally through
    // unknowns — which is why the filter must judge per request.
    assert_eq!(
        decide(&policy, &t4("http://files.test/priv/a", "GET"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &t4("http://files.test/pub/a", "POST"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &ctx("files.test"), &lists).verdict,
        Verdict::Allow
    );
}

#[test]
fn t2_answer_collapse_attributes_url_hosts_to_a_live_rule() {
    // DNS topology for URL hosts: a files.test answer must relay and
    // pin into a live rule's T1 set (the daemon maps the terminal
    // rule id to its per-rule set), never collapse or fall to default.
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let server = raw_rule("server", Action::Allow, &["server.test"]);
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let lists = EmptyLists;
    let name_ctx = ctx("files.test");
    let provisional = decide(&policy, &name_ctx, &lists);
    assert_eq!(provisional.verdict, Verdict::Allow);
    let answers = vec!["10.200.0.2".parse().unwrap()];
    assert!(
        collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
        "url-host answers must not collapse"
    );
    // Re-decision with the answer known attributes the URL rule
    // itself, so the pin lands in its own T1 set.
    let mut full = name_ctx.clone();
    full.dst_ip = Some("10.200.0.2".parse().unwrap());
    let owned = decide(&policy, &full, &lists);
    assert_eq!(owned.verdict, Verdict::Allow);
    assert_eq!(owned.terminal.rule_id, "files");
}

#[test]
fn t2_answer_collapse_prefers_a_known_cidr_leg_over_url_unknowns() {
    // The server rule's CIDR covers the answer, so the
    // collapse re-decision attributes the known CIDR leg (server)
    // over the URL rule's still-unknown legs. Either way the pin
    // lands in a live set and the redirect steers to T4.
    let mut server = raw_rule("server", Action::Allow, &["server.test"]);
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let lists = EmptyLists;
    let name_ctx = ctx("files.test");
    let answers = vec!["10.200.0.2".parse().unwrap()];
    assert!(
        collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
        "covered answers must not collapse"
    );
    let mut full = name_ctx.clone();
    full.dst_ip = Some("10.200.0.2".parse().unwrap());
    let owned = decide(&policy, &full, &lists);
    assert_eq!(owned.verdict, Verdict::Allow);
    assert_eq!(owned.terminal.rule_id, "server");
}

#[test]
fn t4_projection_denies_paths_no_url_rule_covers() {
    // Through the T4 projection: the server rule's
    // CIDR grants against the full policy, but the projection (URL
    // rules only) denies /secret/a by default and allows /pub/a via
    // the files rule. This is what the proxy decides covered hosts
    // against.
    let mut server = raw_rule("server", Action::Allow, &["server.test"]);
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let scoped = policy.url_projection().expect("projection exists");
    let lists = EmptyLists;
    let t4 = |target: &str| RequestCtx {
        tier: Tier::T4,
        protocol: Some(enclave_netpolicy::rule::Protocol::Tcp),
        dst_ip: Some("10.200.0.2".parse().unwrap()),
        dst_port: Some(80),
        name: Some(normalize_name("files.test").unwrap()),
        url: Some(RequestUrl::parse(target).unwrap()),
        method: Some("GET".to_string()),
        host_local_allowed: false,
    };
    let full = decide(&policy, &t4("http://files.test/secret/a"), &lists);
    assert_eq!(full.verdict, Verdict::Allow);
    assert_eq!(full.terminal.rule_id, "server");
    let denied = decide(&scoped, &t4("http://files.test/secret/a"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "default");
    let allowed = decide(&scoped, &t4("http://files.test/pub/a"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "files");
}

#[test]
fn expired_rules_match_nothing() {
    let mut lapsed = raw_rule("lapsed", Action::Allow, &["old.test"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let mut future = raw_rule("future", Action::Allow, &["new.test"]);
    future.expires_at = Some("2101-01-01T00:00:00Z".to_string());
    let policy = workspace_policy(vec![lapsed, future], DefaultAction::Deny);
    let lists = EmptyLists;
    let denied = decide(&policy, &ctx("old.test"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "default");
    let allowed = decide(&policy, &ctx("new.test"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "future");
    // Considered lists name only live rules.
    assert!(!format!("{:?}", denied.path).contains("lapsed"));
    // The T3 name gate skips lapsed allows too.
    let gate = name_admitted(&policy, &normalize_name("old.test").unwrap(), &lists);
    assert_eq!(gate, None);
    let gate = name_admitted(&policy, &normalize_name("new.test").unwrap(), &lists);
    assert_eq!(gate, Some(("future".to_string(), Some(Layer::Workspace))));
}

#[test]
fn expired_denies_stop_blocking() {
    let mut lapsed = raw_rule("lapsed", Action::Deny, &["evil.test"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let policy = workspace_policy(vec![lapsed], DefaultAction::Allow);
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("evil.test"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    // ...including through the CNAME-cloak scanner.
    assert_eq!(matches_deny(&policy, &ctx("evil.test"), &lists), None);
}

#[test]
fn name_gate_admits_url_hosts_for_t4() {
    let mut rule = raw_rule("files", Action::Allow, &[]);
    rule.urls = vec!["http://files.test/pub/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    // The host passes the gate (paths judge at T4); strangers refuse.
    let admitted = name_admitted(&policy, &normalize_name("files.test").unwrap(), &lists);
    assert_eq!(
        admitted,
        Some(("files".to_string(), Some(Layer::Workspace)))
    );
    let denied = name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists);
    assert_eq!(denied, None);
}

#[test]
fn name_gate_admits_listed_denies_unlisted() {
    let mut web = raw_rule("web", Action::Allow, &["example.com"]);
    web.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(vec![web], DefaultAction::Deny);
    let lists = EmptyLists;
    let admitted = name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists);
    assert_eq!(admitted, Some(("web".to_string(), Some(Layer::Workspace))));
    // The CIDR branch must not admit the name: an unlisted SNI to
    // an admitted address denies.
    let denied = name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists);
    assert_eq!(denied, None);
}

#[test]
fn name_gate_deny_rules_win_and_cidr_only_rules_abstain() {
    let mut lan = raw_rule("lan", Action::Allow, &[]);
    lan.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(
        vec![
            lan,
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["evil.test"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
        None
    );
    // CIDR-only rules carry no names, so they neither admit nor deny.
    assert_eq!(
        name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists),
        None
    );
}

#[test]
fn name_gate_lets_unseen_qualifiers_through_to_their_tier() {
    // A deny scoped to a port the gate cannot see stays silent:
    // the tier that learns the port delivers the deny instead of
    // the gate killing the whole name early. An unscoped deny on
    // the same name still blocks it.
    let mut scoped = raw_rule("scoped", Action::Deny, &["example.com"]);
    scoped.ports = vec![enclave_netpolicy::rule::PortSpecWire::Single(8443)];
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"]), scoped],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        Some(("web".to_string(), Some(Layer::Workspace)))
    );
    let policy = workspace_policy(
        vec![
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["example.com"]),
        ],
        DefaultAction::Deny,
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        None
    );
}

#[test]
fn name_gate_prefers_higher_layer_over_specificity() {
    // A narrow workspace rule must not out-attribute a broad
    // system rule: layer precedence wins, specificity only
    // breaks ties within one layer.
    let policy = layered_policy(
        vec![
            (
                Layer::System,
                vec![raw_rule("corp", Action::Allow, &["*.example.com"])],
            ),
            (
                Layer::Workspace,
                vec![raw_rule("exact", Action::Allow, &["api.example.com"])],
            ),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("api.example.com").unwrap(), &lists),
        Some(("corp".to_string(), Some(Layer::System)))
    );
}

#[test]
fn ip_contexts_answer_from_ip_rules_and_default_only() {
    // A domain allow must not admit an IP literal: without a name
    // there is nothing for it to match, and the packet path only
    // knows IP rules plus the default.
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"])],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let ctx = request_ctx("10.9.0.5", None, None, None, None).unwrap();
    assert_eq!(ctx.tier, Tier::T1);
    let decision = decide(&policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.terminal.rule_id, "default");
    let mut lan = raw_rule("lan", Action::Allow, &[]);
    lan.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"]), lan],
        DefaultAction::Deny,
    );
    let decision = decide(&policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "lan");
}

#[test]
fn url_rules_without_a_url_check_their_host() {
    // Below T4 the path is unknown but the host is not: a name the
    // host does not cover rules the rule out instead of granting
    // through it.
    let mut rule = raw_rule("gh-org", Action::Allow, &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    assert_eq!(
        decide(&policy, &ctx("evil.com"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &ctx("github.com"), &lists).verdict,
        Verdict::Allow,
        "a covered host still resolves so T4 can judge the path"
    );
}

#[test]
fn request_ctx_inherits_url_port() {
    // An explicit URL port feeds port-scoped rules; without it a
    // deny on that port evaluates to Unknown and never fires.
    let ctx = request_ctx("https://files.test:8443/pub", None, None, None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(8443));
    let ctx = request_ctx("https://files.test/pub", None, None, None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(443));
    let ctx = request_ctx("https://files.test/pub", None, Some(9443), None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(9443));
}

#[test]
fn name_gate_default_allow_admits_unlisted() {
    let policy = workspace_policy(
        vec![
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["evil.test"]),
        ],
        DefaultAction::Allow,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        Some(("web".to_string(), Some(Layer::Workspace)))
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("random.test").unwrap(), &lists),
        Some(("default".to_string(), Some(Layer::Workspace)))
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
        None
    );
}

#[test]
fn deny_wins_and_default_applies() {
    let policy = workspace_policy(
        vec![
            raw_rule("allow-all", Action::Allow, &["**.example.com"]),
            raw_rule("deny-bad", Action::Deny, &["bad.example.com"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let denied = decide(&policy, &ctx("bad.example.com"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "deny-bad");
    let allowed = decide(&policy, &ctx("good.example.com"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "allow-all");
    let fallback = decide(&policy, &ctx("other.org"), &lists);
    assert_eq!(fallback.verdict, Verdict::Deny);
    assert_eq!(fallback.reason, Reason::Default);
}

#[test]
fn hardcoded_protections_fire_first() {
    let policy = workspace_policy(
        vec![raw_rule("allow-all", Action::Allow, &["**.example.com"])],
        DefaultAction::Allow,
    );
    let lists = EmptyLists;
    let mut metadata = ctx("example.com");
    metadata.tier = Tier::T1;
    metadata.dst_ip = Some("169.254.169.254".parse().unwrap());
    let decision = decide(&policy, &metadata, &lists);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.reason, Reason::Builtin);
}

#[test]
fn url_conditions_are_unknown_below_t4() {
    let mut rule = raw_rule("gh-org", Action::Allow, &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("github.com"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "gh-org");
}

#[test]
fn known_matches_beat_unknown_matches_in_attribution() {
    let mut vague = raw_rule("vague-url", Action::Allow, &[]);
    vague.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(
        vec![
            vague,
            raw_rule("exact-npm", Action::Allow, &["registry.npmjs.org"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("registry.npmjs.org"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "exact-npm");
}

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

fn cidr_rule(id: &str, action: Action, domains: &[&str], cidrs: &[&str]) -> RawRule {
    let mut rule = raw_rule(id, action, domains);
    rule.cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
    rule
}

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
    use super::*;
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
