use super::*;

#[test]
fn rebinding_answers_fail_closed_unless_excepted() {
    let rebound = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response = ask(&rebound, 0x1008, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2);
    let record = next_record(&rebound);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.reason, Reason::RebindingBlocked);
    assert!(rebound.daemon.requests.try_recv().is_err());

    let excepted = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_cidrs(
                "corp",
                &["intranet.corp.example"],
                &["192.168.0.0/16"],
            )],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response =
        ask(&excepted, 0x1009, b"\x08intranet\x04corp\x07example\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
}

#[test]
fn disabling_private_blocking_relays_private_but_not_unusable() {
    let open = DnsPolicy {
        block_private_answers: false,
        ..DnsPolicy::default()
    };
    let lan = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            open.clone(),
        ),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response = ask(&lan, 0x100c, b"\x03lan\x04test\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0, "private relays when unblocked");
    let zero = harness(
        bundle(Mode::Enforce, DefaultAction::Allow, Vec::new(), open),
        1,
        vec![a_answer([0, 0, 0, 0], 300)],
        true,
    );
    let response = ask(&zero, 0x100d, b"\x04zero\x04test\x00", 1).expect("answered");
    assert_ne!(
        response[3] & 0x0f,
        0,
        "unusable answers drop unconditionally"
    );
}

#[test]
fn builtin_ranges_ignore_the_rebinding_exception() {
    // 169.254.169.254 with an explicit CIDR rule: the rebinding
    // filter excepts it, but hardcoded metadata protection still
    // denies at collapse. Explicit listing opens RFC1918, ULA,
    // and CGNAT answers only — never builtin ranges.
    let meta = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_cidrs("meta", &["meta.test"], &["169.254.169.254/32"])],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([169, 254, 169, 254], 300)],
        true,
    );
    let response = ask(&meta, 0x100b, b"\x04meta\x04test\x00", 1).expect("answered");
    assert_ne!(response[3] & 0x0f, 0);
    let record = next_record(&meta);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("builtin:metadata"));
}
