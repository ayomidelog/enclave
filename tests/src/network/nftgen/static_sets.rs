use super::*;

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
