use super::*;

use std::collections::BTreeMap;

use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
use enclave_netpolicy::policy::{
    AdminFlags, DefaultAction, DnsPolicy, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
    ResponsePolicy, TcpResponse, TlsPolicy,
};
use enclave_netpolicy::rule::{EnforcementLevel, PortSpecWire, RawRule};

fn raw_rule(id: &str, action: Action, domains: &[&str], cidrs: &[&str]) -> RawRule {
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

fn bundle(mode: Mode, default: DefaultAction, rules: Vec<RawRule>) -> RawPolicyBundle {
    bundle_full(
        mode,
        default,
        rules,
        DnsPolicy::default(),
        ResponsePolicy::default(),
    )
}

fn bundle_full(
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

fn compiled(bundle: RawPolicyBundle) -> Policy {
    compile(bundle, AdminFlags::default())
        .expect("test bundle compiles")
        .policy
}

fn input(policy: &Policy) -> GenInput<'_> {
    GenInput {
        policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: false,
        host_local_allowed: false,
    }
}

fn line_index(script: &str, needle: &str) -> usize {
    script
        .find(needle)
        .unwrap_or_else(|| panic!("{needle} missing from:\n{script}"))
}

#[test]
fn allowlist_renders_dynamic_sets_hardcoded_dnat_and_drops() {
    let mut npm = raw_rule("npm", Action::Allow, &["registry.npmjs.org"], &[]);
    npm.ports = vec![PortSpecWire::Single(443)];
    npm.protocol = Some(Protocol::Tcp);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![npm]));
    let script = ruleset(&input(&policy));
    assert!(
        script.starts_with("destroy table inet enclave_ws\n"),
        "{script}"
    );
    assert!(script.contains("set allowed_v4_0 {"), "{script}");
    assert!(script.contains("set allowed_v6_0 {"), "{script}");
    assert!(
        script.contains("ip daddr @allowed_v4_0 tcp dport 443 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @allowed_v6_0 tcp dport 443 counter accept"),
        "{script}"
    );
    assert!(script.contains("169.254.0.0/16"), "{script}");
    assert!(script.contains("100.100.100.200/32"), "{script}");
    assert!(script.contains("127.0.0.0/8"), "{script}");
    assert!(
        script.contains("type nat hook output priority dstnat"),
        "{script}"
    );
    assert!(
        script.contains("udp dport 53 counter dnat ip to 10.200.0.2:53"),
        "{script}"
    );
    assert!(
        script.contains("tcp dport 853 counter drop comment \"enclave-deny\""),
        "{script}"
    );
    assert!(
        script.contains("udp dport 443 counter drop comment \"enclave-deny\""),
        "{script}"
    );
    assert!(
        script.contains("meta l4proto tcp counter reject with tcp reset"),
        "{script}"
    );
    assert!(script.contains("policy drop"), "{script}");
}

#[test]
fn denies_render_before_allows_with_per_rule_static_sets() {
    let mut allow = raw_rule("web", Action::Allow, &["example.com"], &[]);
    allow.ports = vec![PortSpecWire::Single(443)];
    allow.protocol = Some(Protocol::Tcp);
    let deny = raw_rule("no-lan", Action::Deny, &[], &["10.0.0.0/8"]);
    // Document order is allow-first; render order must be deny-first.
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set static_deny_v4_0 {"), "{script}");
    assert!(script.contains("elements = { 10.0.0.0/8 }"), "{script}");
    assert!(script.contains("set allowed_v4_1 {"), "{script}");
    let deny_at = line_index(&script, "ip daddr @static_deny_v4_0 counter drop");
    let allow_at = line_index(
        &script,
        "ip daddr @allowed_v4_1 tcp dport 443 counter accept",
    );
    assert!(deny_at < allow_at, "{script}");
}

#[test]
fn domain_denies_have_no_t1_footprint() {
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Allow,
        vec![raw_rule("no-evil", Action::Deny, &["evil.example"], &[])],
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("allowed_v4_0"), "{script}");
    assert!(!script.contains("static_deny_v4_0"), "{script}");
}

#[test]
fn url_only_allows_are_tcp_reachable_without_ports() {
    let mut rule = raw_rule("gh", Action::Allow, &[], &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 meta l4proto tcp counter accept"),
        "{script}"
    );
}

#[test]
fn mixed_url_and_domain_allows_lift_the_tcp_default() {
    let mut rule = raw_rule("both", Action::Allow, &["example.com"], &[]);
    rule.urls = vec!["https://example.com/a/**".to_string()];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @allowed_v6_0 counter accept"),
        "{script}"
    );
}

#[test]
fn ports_without_protocol_match_tcp_and_udp() {
    let mut rule = raw_rule("db", Action::Allow, &[], &["10.20.0.0/16"]);
    rule.ports = vec![PortSpecWire::Single(5432)];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @static_allow_v4_0 tcp dport 5432 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip daddr @static_allow_v4_0 udp dport 5432 counter accept"),
        "{script}"
    );
}

#[test]
fn port_ranges_and_lists_render_as_nft_sets() {
    let mut rule = raw_rule("web", Action::Allow, &["example.com"], &[]);
    rule.ports = vec![
        PortSpecWire::Single(443),
        PortSpecWire::Range("8000-8001".to_string()),
    ];
    rule.protocol = Some(Protocol::Tcp);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("tcp dport { 443, 8000-8001 } counter accept"),
        "{script}"
    );
}

#[test]
fn icmp_denies_with_ports_render_nothing_like_the_engine() {
    let mut deny = raw_rule("no-ping", Action::Deny, &[], &["203.0.113.0/24"]);
    deny.ports = vec![PortSpecWire::Single(80)];
    deny.protocol = Some(Protocol::Icmp);
    let mut allow = raw_rule("ping", Action::Allow, &[], &["198.51.100.0/24"]);
    allow.protocol = Some(Protocol::Icmp);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("203.0.113.0/24"), "{script}");
    assert!(
        script.contains("meta l4proto { icmp, ipv6-icmp } counter accept"),
        "{script}"
    );
}

#[test]
fn expired_rules_leave_no_footprint_and_compact_indices() {
    let mut lapsed = raw_rule("lapsed", Action::Allow, &[], &["10.9.0.0/24"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let live = raw_rule("live", Action::Allow, &[], &["10.8.0.0/24"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![lapsed, live],
    ));
    // Indices compact: the live rule takes slot 0 in both the script
    // and the insertion mapping.
    assert_eq!(rule_ids_in_order(&policy), vec!["live".to_string()]);
    let script = ruleset(&input(&policy));
    assert!(!script.contains("10.9.0.0/24"), "{script}");
    assert!(script.contains("10.8.0.0/24"), "{script}");
    assert!(script.contains("static_allow_v4_0"), "{script}");
    assert!(!script.contains("static_allow_v4_1"), "{script}");
    assert!(!script.contains("allowed_v4_1"), "{script}");
}

#[test]
fn doh_sets_and_drops_render_empty_until_feeds_populate() {
    // The mechanism (interval sets plus 443 drops naming them) ships;
    // list contents arrive with feeds. The timeout flag lets resolved
    // endpoints expire with the answer TTL
    // while static networks install without one.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set doh_v4 {"), "{script}");
    assert!(script.contains("set doh_v6 {"), "{script}");
    assert!(script.contains("flags interval,timeout;"), "{script}");
    assert!(
        script.contains("ip daddr @doh_v4 tcp dport 443 counter drop"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @doh_v6 tcp dport 443 counter drop"),
        "{script}"
    );
}

#[test]
fn t3_redirect_follows_enforcement_level_and_default() {
    // Ip level: no proxy rules at all.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("enclave-t3"), "{script}");
    assert!(!script.contains("127.0.0.1 tcp dport"), "{script}");

    // Sni + default-deny: gated per allow set.
    let mut sni = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
    );
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
    // The rewritten daddr (127.0.0.1) needs its own accept ahead of the
    // static loopback block; REDIRECT leaves oif on the egress device.
    let proxy_pos = script
        .find("ip daddr 127.0.0.1 tcp dport 8443 counter accept")
        .expect("proxy accept must render");
    let deny_pos = script
        .find("ip daddr @static_deny_v4 counter drop")
        .expect("static deny must render");
    assert!(proxy_pos < deny_pos, "{script}");

    // Sni + default-allow: ungated, but still v4-only: the proxy
    // listens v4, so the redirect must not catch v6.
    let mut open = bundle(Mode::Enforce, DefaultAction::Allow, Vec::new());
    open.enforcement = EnforcementLevel::Sni;
    let policy = compiled(open);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } meta nfproto ipv4 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );

    // Sni + monitor: ungated (observe everything), v4-only likewise.
    let mut observing = bundle(Mode::Monitor, DefaultAction::Deny, Vec::new());
    observing.enforcement = EnforcementLevel::Sni;
    let policy = compiled(observing);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } meta nfproto ipv4 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
}

#[test]
fn allow_lists_get_indexed_dynamic_sets_and_redirects() {
    use enclave_netpolicy::policy::RawListReference;
    let mut doc = bundle(Mode::Enforce, DefaultAction::Deny, Vec::new());
    if let Some(layer) = doc
        .layers
        .get_mut(&enclave_netpolicy::policy::Layer::Workspace)
    {
        layer.lists = vec![
            RawListReference {
                reference: "ads@1".to_string(),
                action: Action::Allow,
                exceptions: Vec::new(),
                categories: Vec::new(),
            },
            RawListReference {
                reference: "trackers@2".to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories: Vec::new(),
            },
        ];
    }
    let policy = compiled(doc);
    assert_eq!(
        list_ids_in_order(&policy),
        vec!["list:ads@1".to_string()],
        "deny lists admit nothing, so only allows index"
    );
    let script = ruleset(&input(&policy));
    assert!(script.contains("set list_v4_0"), "{script}");
    assert!(script.contains("set list_v6_0"), "{script}");
    assert!(!script.contains("list_v4_1"), "{script}");
    assert!(
        script.contains("ip daddr @list_v4_0 counter accept"),
        "{script}"
    );
    assert!(
        script.contains("ip6 daddr @list_v6_0 counter accept"),
        "{script}"
    );
    // Ip level: no T3 redirect for the list set.
    assert!(!script.contains("redirect"), "{script}");
    // SNI level: the gated redirect covers the list set too.
    let mut sni = bundle(Mode::Enforce, DefaultAction::Deny, Vec::new());
    if let Some(layer) = sni
        .layers
        .get_mut(&enclave_netpolicy::policy::Layer::Workspace)
    {
        layer.lists = vec![RawListReference {
            reference: "ads@1".to_string(),
            action: Action::Allow,
            exceptions: Vec::new(),
            categories: Vec::new(),
        }];
    }
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @list_v4_0 meta mark != 0xeac1 counter redirect to :8443"),
        "{script}"
    );
}

#[test]
fn protocol_drops_sort_between_port_naming_and_portless_allows() {
    // Only a rule naming the port wins over DoT/QUIC drops; a
    // portless allow (even a wide static one) must not preempt them.
    let mut naming = raw_rule("dot", Action::Allow, &[], &["10.9.0.0/16"]);
    naming.ports = vec![PortSpecWire::Single(853)];
    let open = raw_rule("lan", Action::Allow, &[], &["10.200.0.0/24"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![open, naming],
    ));
    let script = ruleset(&input(&policy));
    let named = script
        .find("tcp dport 853")
        .expect("port-naming allow must render");
    let drop = script
        .find("tcp dport 853 counter drop")
        .expect("DoT drop must render");
    let portless = script
        .find("ip daddr @static_allow_v4_0 counter accept")
        .expect("portless allow must render");
    assert!(named < drop, "{script}");
    assert!(drop < portless, "{script}");
    // QUIC likewise sorts above the portless static cover.
    let quic = script
        .find("udp dport 443 counter drop")
        .expect("QUIC drop must render");
    assert!(quic < portless, "{script}");
}

#[test]
fn sinkhole_default_redirects_explicit_stays_owned() {
    use enclave_netpolicy::policy::{OnDeny, DEFAULT_SINKHOLE_V4};
    // Default sinkhole at SNI level: ungated T3 redirect, no owner set.
    let dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        ..DnsPolicy::default()
    };
    let mut sni = bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
        dns,
        ResponsePolicy::default(),
    );
    sni.enforcement = EnforcementLevel::Sni;
    let policy = compiled(sni);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(&format!(
            "tcp dport {{ 80, 443 }} ip daddr {DEFAULT_SINKHOLE_V4} meta mark != 0xeac1 counter redirect to :8443"
        )),
        "{script}"
    );
    assert!(!script.contains("sinkhole_v4"), "{script}");
    // Explicit sinkhole: owned set plus a port-scoped accept ahead of
    // the static blocks, and no redirect of the owner's address.
    let owned_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: Some("10.9.9.9".parse().unwrap()),
        ..DnsPolicy::default()
    };
    let owned = bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
        owned_dns,
        ResponsePolicy::default(),
    );
    let policy = compiled(owned);
    let script = ruleset(&input(&policy));
    assert!(script.contains("set sinkhole_v4"), "{script}");
    assert!(script.contains("10.9.9.9/32"), "{script}");
    let accept = script
        .find("ip daddr @sinkhole_v4 tcp dport { 80, 443 } counter accept")
        .expect("sinkhole accept must render");
    let deny = script
        .find("ip daddr @static_deny_v4 counter drop")
        .expect("static deny must render");
    assert!(accept < deny, "{script}");
    assert!(!script.contains("ip daddr 10.9.9.9"), "{script}");
    // Other on_deny modes render neither.
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("sinkhole"), "{script}");
}

#[test]
fn t3_ports_merge_tls_extras_deduped() {
    let mut bundle = bundle(Mode::Enforce, DefaultAction::Allow, Vec::new());
    bundle.enforcement = EnforcementLevel::Sni;
    bundle.tls.tls_ports = vec![8443, 443, 8443];
    let policy = compiled(bundle);
    let script = ruleset(&input(&policy));
    assert!(script.contains("tcp dport { 80, 443, 8443 }"), "{script}");
}

#[test]
fn dynamic_sets_carry_size_backstops() {
    // One runaway rule cannot grow its sets without bound; the
    // daemon's per-workspace cap sits beneath this per-set backstop.
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("size 65536"), "{script}");
}

#[test]
fn default_allow_keeps_hardcoded_and_protocol_drops() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("policy accept"), "{script}");
    assert!(
        script.contains("ip daddr @static_deny_v4 counter drop"),
        "{script}"
    );
    assert!(script.contains("tcp dport 853 counter drop"), "{script}");
    assert!(
        script.contains("counter accept comment \"enclave-allow\""),
        "{script}"
    );
    assert!(!script.contains("reject with tcp reset"), "{script}");
}

#[test]
fn monitor_installs_no_drops_but_hardcoded() {
    let mut allow = raw_rule("npm", Action::Allow, &["registry.npmjs.org"], &[]);
    allow.ports = vec![PortSpecWire::Single(443)];
    let deny = raw_rule("no-lan", Action::Deny, &[], &["10.0.0.0/8"]);
    let policy = compiled(bundle(
        Mode::Monitor,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    let script = ruleset(&input(&policy));
    assert!(script.contains("policy accept"), "{script}");
    assert!(
        script.contains("ip daddr @static_deny_v4 counter drop"),
        "{script}"
    );
    assert!(script.contains("dnat ip to 10.200.0.2:53"), "{script}");
    assert!(!script.contains("tcp dport 853"), "{script}");
    assert!(!script.contains("udp dport 443"), "{script}");
    assert!(!script.contains("@doh_v4"), "{script}");
    assert!(!script.contains("@allowed_v4_"), "{script}");
    assert!(!script.contains("static_allow"), "{script}");
    assert!(!script.contains("static_deny_v4_0"), "{script}");
}

#[test]
fn tcp_drop_response_omits_the_reject() {
    let response = ResponsePolicy {
        tcp: TcpResponse::Drop,
        ..ResponsePolicy::default()
    };
    let policy = compiled(bundle_full(
        Mode::Enforce,
        DefaultAction::Deny,
        Vec::new(),
        DnsPolicy::default(),
        response,
    ));
    let script = ruleset(&input(&policy));
    assert!(!script.contains("reject"), "{script}");
    assert!(
        script.contains("counter drop comment \"enclave-deny\""),
        "{script}"
    );
}

#[test]
fn v6_absence_drops_the_family_presence_keeps_essentials() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let flat = ruleset(&input(&policy));
    assert!(flat.contains("meta nfproto ipv6 counter drop"), "{flat}");
    let v6 = ruleset(&GenInput {
        policy: &policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: true,
        host_local_allowed: false,
    });
    assert!(!v6.contains("meta nfproto ipv6 counter drop"), "{v6}");
    assert!(v6.contains("icmpv6 type { destination-unreachable"), "{v6}");
    assert!(
        v6.contains("meta nfproto ipv6 udp dport 53 counter drop"),
        "{v6}"
    );
    assert!(
        v6.contains("meta nfproto ipv6 tcp dport 53 counter drop"),
        "{v6}"
    );
}

#[test]
fn t3_redirects_stay_v4_only_in_every_mode() {
    for (mode, default) in [
        (Mode::Enforce, DefaultAction::Deny),
        (Mode::Enforce, DefaultAction::Allow),
        (Mode::Monitor, DefaultAction::Allow),
    ] {
        let policy = compiled(bundle(mode, default, Vec::new()));
        let script = ruleset(&GenInput {
            policy: &policy,
            netd_ip: "10.200.0.2".parse().unwrap(),
            ipv6_egress: true,
            host_local_allowed: false,
        });
        for line in script.lines().filter(|line| line.contains("redirect to")) {
            assert!(
                line.contains("nfproto ipv4") || line.contains("ip daddr"),
                "v6 must never redirect into the v4-only listener: {line}"
            );
        }
    }
}

#[test]
fn host_local_allowance_lifts_only_loopback() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let strict = ruleset(&input(&policy));
    assert!(strict.contains("127.0.0.0/8"), "{strict}");
    let loose = ruleset(&GenInput {
        policy: &policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: false,
        host_local_allowed: true,
    });
    assert!(!loose.contains("127.0.0.0/8"), "{loose}");
    assert!(!loose.contains("::1/128"), "{loose}");
    assert!(loose.contains("169.254.0.0/16"), "{loose}");
    assert!(loose.contains("100.100.100.200/32"), "{loose}");
}

#[test]
fn overlapping_cidrs_collapse_to_their_cover() {
    let rule = raw_rule(
        "lan",
        Action::Allow,
        &[],
        &["10.1.0.0/16", "10.0.0.0/8", "10.1.0.0/16", "2001:db8::/32"],
    );
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![rule]));
    let script = ruleset(&input(&policy));
    assert!(script.contains("elements = { 10.0.0.0/8 }"), "{script}");
    assert!(!script.contains("10.1.0.0/16"), "{script}");
}

#[test]
fn hardcoded_ranges_are_pairwise_disjoint() {
    for allowed in [false, true] {
        let (v4, v6) = hardcoded_cidrs(allowed);
        for family in [&v4, &v6] {
            let parsed: Vec<_> = family
                .iter()
                .map(|cidr| enclave_netpolicy::cidr::CidrRule::parse(cidr).unwrap())
                .collect();
            for (i, a) in parsed.iter().enumerate() {
                for b in &parsed[i + 1..] {
                    assert!(
                        !a.covers(b) && !b.covers(a),
                        "hardcoded overlap: {} vs {}",
                        a.as_cidr(),
                        b.as_cidr()
                    );
                }
            }
        }
    }
}

/// Every representative ruleset parses under `nft --check`.
///
/// Three modes, all honest: without an nft binary the test skips; with one
/// but without netlink access it asserts the parse stage passes (a syntax
/// error prints before netlink init fails); with netlink access (the
/// privileged suite) it requires a clean check. The live kernel apply is
/// covered separately by the privileged slice-G tests.
#[test]
fn generated_rulesets_pass_nft_check() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let probe = Command::new("nft")
        .args(["--check", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();
    let mut probe = match probe {
        Ok(child) => child,
        Err(_) => return,
    };
    // A table add in check mode creates nothing but initializes the
    // netlink cache, so it passes with access and fails without it.
    probe
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"add table inet enclave_probe_check\n")
        .expect("write");
    let probe_out = probe.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&probe_out.stderr);
    let strict = probe_out.status.success() || !stderr.contains("Operation not permitted");
    if !probe_out.status.success() && !stderr.contains("Operation not permitted") {
        panic!("nft --check probe failed unexpectedly: {stderr}");
    }

    let mut npm = raw_rule("npm", Action::Allow, &["registry.npmjs.org"], &[]);
    npm.ports = vec![PortSpecWire::Single(443)];
    npm.protocol = Some(Protocol::Tcp);
    let deny = raw_rule("no-lan", Action::Deny, &[], &["10.0.0.0/8"]);
    let mut url_rule = raw_rule("gh", Action::Allow, &[], &[]);
    url_rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let mut sni_deny = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &["example.com"], &[])],
    );
    sni_deny.enforcement = EnforcementLevel::Sni;
    let mut sni_allow = bundle(Mode::Enforce, DefaultAction::Allow, Vec::new());
    sni_allow.enforcement = EnforcementLevel::Sni;
    let scripts = [
        compiled(bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![npm, deny, url_rule],
        )),
        compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new())),
        compiled(bundle(Mode::Monitor, DefaultAction::Deny, Vec::new())),
        compiled(sni_deny),
        compiled(sni_allow),
    ];
    for policy in &scripts {
        for ipv6_egress in [false, true] {
            let script = ruleset(&GenInput {
                policy,
                netd_ip: "10.200.0.2".parse().unwrap(),
                ipv6_egress,
                host_local_allowed: false,
            });
            // `destroy` names a table that exists only inside workspace
            // netnses, so the check validates everything after it; the
            // destroy line itself is one fixed string pinned by the
            // starts_with assertion above.
            let script = script
                .strip_prefix("destroy table inet enclave_ws\n")
                .expect("destroy prefix")
                .to_string();
            let mut child = Command::new("nft")
                .args(["--check", "-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn nft");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(script.as_bytes())
                .expect("write");
            let out = child.wait_with_output().expect("wait");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("syntax error"),
                "generated ruleset has a syntax error: {stderr}\n{script}"
            );
            if strict {
                assert!(
                    out.status.success(),
                    "nft --check rejected a generated ruleset: {stderr}\n{script}"
                );
            }
        }
    }
}

#[test]
fn default_allow_defines_shared_sets_after_the_drops() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let script = ruleset(&input(&policy));
    assert!(script.contains("set allowed_v4 {"), "{script}");
    assert!(script.contains("set allowed_v6 {"), "{script}");
    assert!(
        script.contains("ip daddr @allowed_v4 counter accept"),
        "{script}"
    );
    let drop_at = line_index(&script, "tcp dport 853 counter drop");
    let shared_at = line_index(&script, "ip daddr @allowed_v4 counter accept");
    assert!(drop_at < shared_at, "{script}");
    let deny = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&deny));
    assert!(!script.contains("set allowed_v4 {"), "{script}");
}

#[test]
fn rule_ids_follow_generator_order() {
    let allow = raw_rule("b-second", Action::Allow, &["example.com"], &[]);
    let deny = raw_rule("a-first", Action::Deny, &[], &["10.0.0.0/8"]);
    let policy = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow, deny],
    ));
    assert_eq!(rule_ids_in_order(&policy), vec!["a-first", "b-second"]);
    assert_eq!(
        insertion_sets(Some(1)),
        ("allowed_v4_1".to_string(), "allowed_v6_1".to_string())
    );
    assert_eq!(
        insertion_sets(None),
        ("allowed_v4".to_string(), "allowed_v6".to_string())
    );
}

#[test]
fn legacy_translation_covers_cidrs_and_rejects_the_rest() {
    use crate::network::policy::{EgressAction, PolicyDefault};
    let mut web = raw_rule("web", Action::Allow, &[], &["10.20.0.0/16"]);
    web.ports = vec![PortSpecWire::Single(443)];
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![web]));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    legacy.validate().expect("translated policy validates");
    assert_eq!(legacy.default, PolicyDefault::Deny);
    // Hardcoded first, the translated allow, then the protocol drops.
    assert_eq!(legacy.egress[0].action, EgressAction::Deny);
    assert!(legacy.egress[0].to.iter().any(|t| t == "127.0.0.0/8"));
    assert_eq!(legacy.egress[1].action, EgressAction::Allow);
    assert_eq!(legacy.egress[1].to, vec!["10.20.0.0/16".to_string()]);
    assert!(legacy.egress.iter().any(|rule| rule.ports == vec![853]));
    // Domains, ranges, and icmp fail loud.
    let domains = compiled(bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule("d", Action::Allow, &["example.com"], &[])],
    ));
    assert!(legacy_fallback(&domains, false).is_err());
    let mut ranged = raw_rule("r", Action::Allow, &[], &["10.0.0.0/8"]);
    ranged.ports = vec![PortSpecWire::Range("8000-8001".to_string())];
    let ranged = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![ranged]));
    assert!(legacy_fallback(&ranged, false).is_err());
    let mut icmp = raw_rule("i", Action::Allow, &[], &["10.0.0.0/8"]);
    icmp.protocol = Some(Protocol::Icmp);
    let icmp = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![icmp]));
    assert!(legacy_fallback(&icmp, false).is_err());
    // v6-only rules vanish (v4-only backend) without mistranslating.
    let v6 = raw_rule("v6", Action::Deny, &[], &["2001:db8::/32"]);
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, vec![v6]));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    assert!(
        legacy.egress.iter().all(|rule| !rule.to.is_empty()
            || rule.action == EgressAction::Deny && !rule.ports.is_empty()),
        "no match-all mistranslation: {legacy:?}"
    );
    // Monitor opens to hardcoded-only.
    let policy = compiled(bundle(
        Mode::Monitor,
        DefaultAction::Deny,
        vec![raw_rule("web", Action::Allow, &[], &["10.20.0.0/16"])],
    ));
    let legacy = legacy_fallback(&policy, false).expect("translates");
    assert_eq!(legacy.default, PolicyDefault::Allow);
    assert_eq!(legacy.egress.len(), 1);
}

#[test]
fn input_chain_closes_direct_ingress_under_enforce_only() {
    let enforcing = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let script = ruleset(&input(&enforcing));
    assert!(
        script.contains("type filter hook input priority 0; policy drop;"),
        "{script}"
    );
    assert!(script.contains("iifname \"lo\" counter accept"), "{script}");
    assert!(
        script.contains("ct state established,related counter accept"),
        "{script}"
    );
    for mode in [Mode::Monitor, Mode::Learn] {
        let observing = compiled(bundle(mode, DefaultAction::Deny, Vec::new()));
        let script = ruleset(&input(&observing));
        assert!(!script.contains("hook input"), "{script}");
    }
}

#[test]
fn input_chain_keeps_neighbor_discovery_with_v6_egress() {
    let policy = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let v4 = ruleset(&input(&policy));
    assert!(!v4.contains("nd-neighbor-solicit"), "{v4}");
    let v6 = ruleset(&GenInput {
        policy: &policy,
        netd_ip: "10.200.0.2".parse().unwrap(),
        ipv6_egress: true,
        host_local_allowed: false,
    });
    assert!(v6.contains("nd-neighbor-solicit"), "{v6}");
}

#[test]
fn digests_are_stable_and_content_sensitive() {
    let first = compiled(bundle(Mode::Enforce, DefaultAction::Deny, Vec::new()));
    let second = compiled(bundle(Mode::Enforce, DefaultAction::Allow, Vec::new()));
    let a = ruleset(&input(&first));
    assert_eq!(digest(&a), digest(&ruleset(&input(&first))));
    assert_ne!(digest(&a), digest(&ruleset(&input(&second))));
    assert_eq!(digest(&a).len(), 64);
}

fn raw_url_rule(id: &str, action: Action, urls: &[&str]) -> RawRule {
    let mut rule = raw_rule(id, action, &[], &[]);
    rule.urls = urls.iter().map(ToString::to_string).collect();
    rule
}

#[test]
fn l7_static_steering_redirects_allow_cidrs_only_for_url_policies() {
    // URL-bearing policy: the gated redirect steers the allow rule's
    // static CIDRs alongside its dynamic pins, so direct-IP dials
    // still reach T3/T4 instead of relaying past them.
    let mut gated = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![
            raw_rule(
                "server",
                Action::Allow,
                &["server.test"],
                &["10.200.0.0/24"],
            ),
            raw_url_rule("files", Action::Allow, &["http://files.test/pub/**"]),
        ],
    );
    gated.enforcement = EnforcementLevel::Url;
    let policy = compiled(gated);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );
    assert!(
        script.contains(
            "tcp dport { 80, 443 } ip daddr @static_allow_v4_0 meta mark != 0xeac1 counter redirect to :8443"
        ),
        "{script}"
    );

    // Same shape without URL matchers: static CIDRs stay direct (an
    // owned sinkhole must refuse fast, unredirected).
    let mut plain = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![raw_rule(
            "server",
            Action::Allow,
            &["server.test"],
            &["10.200.0.0/24"],
        )],
    );
    plain.enforcement = EnforcementLevel::Sni;
    let policy = compiled(plain);
    let script = ruleset(&input(&policy));
    assert!(
        script.contains("ip daddr @allowed_v4_0 meta mark != 0xeac1 counter redirect to :8443"),
        "{script}"
    );
    assert!(
        !script.contains("ip daddr @static_allow_v4_0 meta mark"),
        "{script}"
    );

    // Deny statics never steer, even under a URL policy: denied
    // traffic drops at T1 and must never reach the proxy.
    let mut guarded = bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![
            raw_rule("blocked", Action::Deny, &[], &["192.0.2.0/24"]),
            raw_url_rule("files", Action::Allow, &["http://files.test/pub/**"]),
        ],
    );
    guarded.enforcement = EnforcementLevel::Url;
    let policy = compiled(guarded);
    let script = ruleset(&input(&policy));
    assert!(
        !script.contains("ip daddr @static_deny_v4_0 meta mark"),
        "{script}"
    );
}
