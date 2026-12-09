use super::*;

#[test]
fn cname_chains_past_the_hop_budget_fail_closed() {
    // 17 CNAME hops with no denies anywhere: the scan budget
    // ends at 16 with chain left, so the answer must deny
    // rather than admit unscanned members.
    let mut answers = Vec::new();
    let mut owner = wire_name("shop.example.com");
    for hop in 0..17 {
        let target = wire_name(&format!("hop{hop}.cdn.test"));
        answers.push(rr(&owner, dns_wire::RTYPE_CNAME, 300, &target));
        owner = target;
    }
    let chained = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        answers,
        true,
    );
    let response = ask(&chained, 0x1007, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
    assert_ne!(response[3] & 0x0f, 0);
    let record = next_record(&chained);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(
        record.rule_id.as_deref(),
        Some("builtin:cname-chain-too-long")
    );
}

#[test]
fn cname_chain_aware_denies_cloaked_trackers() {
    let cloaked = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            vec![deny_rule("no-track", &["tracker.example"])],
            DnsPolicy::default(),
        ),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x07tracker\x07example\x00",
            ),
            rr(
                b"\x07tracker\x07example\x00",
                dns_wire::RTYPE_A,
                300,
                &[203, 0, 113, 7],
            ),
        ],
        true,
    );
    let response = ask(&cloaked, 0x1006, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    let record = next_record(&cloaked);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("no-track"));
}

#[test]
fn relayed_https_answers_lose_their_ech_param() {
    // Priority 1, root target, one ECH parameter.
    let mut rdata = vec![0x00, 0x01, 0x00];
    rdata.extend_from_slice(&dns_wire::SVC_PARAM_ECH.to_be_bytes());
    rdata.extend_from_slice(&[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    let https = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        vec![rr(&[0xc0, 0x0c], dns_wire::RTYPE_HTTPS, 300, &rdata)],
        true,
    );
    let response = ask(&https, 0x1010, b"\x07example\x03com\x00", 65).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("parses");
    assert_eq!(records.len(), 1);
    let hints = records[0].https.clone().expect("hints");
    assert!(!hints.has_ech, "relayed hints must not offer ECH");
}

#[test]
fn cname_chain_aware_allows_unlisted_cdn_targets() {
    let cdn = harness(
        allowlist_bundle(),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x05cdn01\x07example\x03net\x00",
            ),
            rr(
                b"\x05cdn01\x07example\x03net\x00",
                dns_wire::RTYPE_A,
                300,
                &[93, 184, 216, 34],
            ),
        ],
        true,
    );
    let response = ask(&cdn, 0x1007, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&cdn);
    assert_eq!(record.verdict, RecordVerdict::Allow);
}

#[test]
fn strict_cname_requires_every_member_allowed() {
    let dns = DnsPolicy {
        cname: CnameMode::Strict,
        ..DnsPolicy::default()
    };
    let strict = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_rule("npm", &["registry.npmjs.org"])],
            dns,
        ),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x05cdn01\x07example\x03net\x00",
            ),
            rr(
                b"\x05cdn01\x07example\x03net\x00",
                dns_wire::RTYPE_A,
                300,
                &[93, 184, 216, 34],
            ),
        ],
        true,
    );
    let response = ask(&strict, 0x100e, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    let record = next_record(&strict);
    assert_eq!(record.verdict, RecordVerdict::Deny);
}
