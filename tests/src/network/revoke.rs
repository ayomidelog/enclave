use super::*;

fn fixture() -> Vec<u8> {
    let path = format!(
        "{}/tests/testdata/netlink-ct-dump.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).expect("fixture exists")
}

#[test]
fn fixture_parses_to_its_two_flows_and_done() {
    let bytes = fixture();
    let mut entries = Vec::new();
    // The capture holds whole datagrams back to back; walk them the way
    // the socket loop does, one message at a time.
    let mut at = 0usize;
    let mut done = false;
    while at + header_len() <= bytes.len() {
        let (length, _) = read_header(&bytes[at..]).expect("header");
        assert!(length >= header_len() && at + length <= bytes.len());
        let mut datagram = Vec::new();
        if parse_datagram(&bytes[at..at + length], &mut datagram).expect("datagram") {
            done = true;
            break;
        }
        entries.extend(datagram);
        at += align(length);
    }
    assert!(done, "fixture ends with DONE");
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        assert_eq!(entry.dst.to_string(), "10.251.0.1");
        assert_eq!(entry.family, AF_INET);
        assert_eq!(entry.proto, 6);
    }
    assert_ne!(entries[0].id, entries[1].id);
}

#[test]
fn every_truncation_fails_without_panicking() {
    let bytes = fixture();
    for end in 0..bytes.len() {
        let mut entries = Vec::new();
        let _ = parse_datagram(&bytes[..end], &mut entries);
    }
}

#[test]
fn destroy_messages_pin_the_wire_format() {
    let entry = Entry {
        id: 0x01020304,
        family: AF_INET,
        proto: 6,
        dst: "10.251.0.1".parse().unwrap(),
    };
    let message = destroy_message(&entry, 7);
    // nlmsghdr(len, type, flags, seq, pid) + nfgenmsg + CTA_ID attr.
    let mut expected = Vec::new();
    expected.extend_from_slice(&28u32.to_ne_bytes());
    expected.extend_from_slice(&0x102u16.to_ne_bytes());
    expected.extend_from_slice(&0x05u16.to_ne_bytes());
    expected.extend_from_slice(&7u32.to_ne_bytes());
    expected.extend_from_slice(&0u32.to_ne_bytes());
    expected.extend_from_slice(&[AF_INET, 0, 0, 0]);
    expected.extend_from_slice(&8u16.to_ne_bytes());
    expected.extend_from_slice(&12u16.to_ne_bytes());
    expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(message, expected);
}

#[test]
fn empty_revocations_skip_the_netns_entirely() {
    let report = revoke_flows_to(1, &[]).expect("empty revokes trivially");
    assert_eq!(report, RevocationReport::default());
}

#[test]
fn missing_netns_fails_loud_not_silent() {
    let missing: u32 = 42424242;
    assert!(std::fs::metadata(format!("/proc/{missing}")).is_err());
    let error = revoke_flows_to(missing, &["10.251.0.1".parse().unwrap()])
        .expect_err("missing pid must fail");
    assert!(format!("{error:#}").contains("netns"), "{error:#}");
}
