use super::*;

fn query_packet(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    let mut packet = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    packet.extend_from_slice(name);
    packet.extend_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0x00, 0x01]);
    packet
}

#[test]
fn stub_query_builds_and_responses_validate() {
    let query = build_a_query("example.com", 0x1234).expect("query");
    let parsed = parse_query(&query).expect("parses");
    assert_eq!(parsed.id, 0x1234);
    assert_eq!(parsed.name, "example.com");
    assert_eq!(parsed.qtype, 1);
    assert_eq!(u16::from_be_bytes([query[2], query[3]]) & 0x0100, 0x0100);
    assert!(build_a_query("", 1).is_none());
    assert!(build_a_query("a..b", 1).is_none());

    // A response with answers validates and yields its addresses.
    let mut response = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ];
    response.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    response.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x07");
    response.extend_from_slice(
        b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07",
    );
    assert_eq!(
        parse_stub_response_addrs(&response, 0x1234),
        vec![
            "10.0.0.7".parse::<IpAddr>().unwrap(),
            "2001:db8::7".parse::<IpAddr>().unwrap(),
        ]
    );
    // Wrong id, not-a-response, and error rcodes yield nothing.
    assert!(parse_stub_response_addrs(&response, 0x1235).is_empty());
    let mut not_response = response.clone();
    not_response[2] &= 0x7f;
    assert!(parse_stub_response_addrs(&not_response, 0x1234).is_empty());
    let mut nx = response.clone();
    nx[3] = (nx[3] & 0xf0) | 3;
    assert!(parse_stub_response_addrs(&nx, 0x1234).is_empty());

    let aaaa = build_aaaa_query("example.com", 0x1234).expect("aaaa query");
    assert_eq!(parse_query(&aaaa).expect("parses").qtype, 28);
}

#[test]
fn queries_parse_the_question() {
    let packet = query_packet(0x1234, b"\x07example\x03com\x00", 1);
    let query = parse_query(&packet).expect("query");
    assert_eq!(
        query,
        Query {
            id: 0x1234,
            name: "example.com".to_string(),
            qtype: 1,
        }
    );
    assert!(parse_query(&packet[..10]).is_none());
    let mut response = packet.clone();
    response[2] |= 0x80;
    assert!(parse_query(&response).is_none());
}

#[test]
fn answers_yield_a_records_with_ttls() {
    let mut packet = query_packet(0x2222, b"\x07example\x03com\x00", 1);
    packet[7] = 0x01;
    packet.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
    ]);
    let records = sniff_a_records(&packet);
    assert_eq!(
        records,
        vec![AddressRecord {
            address: Ipv4Addr::new(93, 184, 216, 34),
            ttl_secs: 60,
        }]
    );
    assert!(sniff_a_records(&packet[..12]).is_empty());
}

#[test]
fn refusals_echo_id_and_question() {
    let packet = query_packet(0xabcd, b"\x07example\x03com\x00", 28);
    let refused = refused_response(&packet).expect("refused");
    assert_eq!(&refused[0..2], &[0xab, 0xcd]);
    assert_eq!(refused[3] & 0x0f, 5);
    assert_eq!(&refused[12..], &packet[12..]);
    let failure = server_failure(&packet).expect("servfail");
    assert_eq!(failure[3] & 0x0f, 2);
}

fn answer_packet(
    id: u16,
    qname: &[u8],
    qtype: u16,
    answers: &[Vec<u8>],
    authority: &[Vec<u8>],
) -> Vec<u8> {
    let mut packet = query_packet(id, qname, qtype);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = answers.len() as u8;
    packet[9] = authority.len() as u8;
    for record in answers.iter().chain(authority.iter()) {
        packet.extend_from_slice(record);
    }
    packet
}

fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut record = Vec::from(owner);
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&[0x00, 0x01]);
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

fn https_rdata(priority: u16, target: &[u8], params: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::from(priority.to_be_bytes());
    rdata.extend_from_slice(target);
    rdata.extend_from_slice(params);
    rdata
}

fn svc_param(key: u16, value: &[u8]) -> Vec<u8> {
    let mut param = Vec::from(key.to_be_bytes());
    param.extend_from_slice(&(value.len() as u16).to_be_bytes());
    param.extend_from_slice(value);
    param
}

#[test]
fn answers_parse_cname_chains_with_targets() {
    let cname = rr(
        &[0xc0, 0x0c],
        RTYPE_CNAME,
        300,
        b"\x05cdn01\x07example\x03net\x00",
    );
    let a = rr(
        b"\x05cdn01\x07example\x03net\x00",
        RTYPE_A,
        60,
        &[93, 184, 216, 34],
    );
    let packet = answer_packet(0x3333, b"\x07example\x03com\x00", 1, &[cname, a], &[]);
    let records = parse_answers(&packet).expect("answers");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].owner, "example.com");
    assert_eq!(records[0].rtype, RTYPE_CNAME);
    assert_eq!(
        records[0].cname_target.as_deref(),
        Some("cdn01.example.net")
    );
    assert_eq!(records[0].ttl, 300);
    assert_eq!(records[1].rtype, RTYPE_A);
    assert_eq!(records[1].rdata, vec![93, 184, 216, 34]);
    assert_eq!(records[1].ttl, 60);
}

#[test]
fn https_hints_parse_v4_v6_and_ech() {
    let mut params = svc_param(1, b"\x02h2");
    params.extend_from_slice(&svc_param(SVC_PARAM_IPV4HINT, &[93, 184, 216, 34]));
    params.extend_from_slice(&svc_param(SVC_PARAM_ECH, b"fake-ech-config"));
    let rdata = https_rdata(1, b"\x00", &params);
    let https = rr(&[0xc0, 0x0c], RTYPE_HTTPS, 300, &rdata);
    let packet = answer_packet(0x4444, b"\x07example\x03com\x00", 65, &[https], &[]);
    let records = parse_answers(&packet).expect("answers");
    let hints = records[0].https.clone().expect("hints");
    assert_eq!(hints.v4, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    assert!(hints.v6.is_empty());
    assert!(hints.has_ech);
}

#[test]
fn ech_stripping_renames_the_key_without_moving_bytes() {
    let mut params = svc_param(SVC_PARAM_IPV4HINT, &[93, 184, 216, 34]);
    params.extend_from_slice(&svc_param(SVC_PARAM_ECH, b"fake-ech-config"));
    let rdata = https_rdata(1, b"\x00", &params);
    let https = rr(&[0xc0, 0x0c], RTYPE_HTTPS, 300, &rdata);
    let a = rr(&[0xc0, 0x0c], RTYPE_A, 300, &[93, 184, 216, 34]);
    let packet = answer_packet(0x5555, b"\x07example\x03com\x00", 65, &[https, a], &[]);
    let (stripped, did) = strip_ech(&packet).expect("strip");
    assert!(did);
    assert_eq!(stripped.len(), packet.len());
    // The renamed packet still parses, with hints intact and ECH gone.
    let records = parse_answers(&stripped).expect("reparse");
    assert_eq!(records.len(), 2);
    let hints = records[0].https.clone().expect("hints");
    assert_eq!(hints.v4, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    assert!(!hints.has_ech);
    assert_eq!(records[1].rdata, vec![93, 184, 216, 34]);
    // No ECH present: same packet back, nothing stripped.
    let plain = rr(&[0xc0, 0x0c], RTYPE_A, 300, &[93, 184, 216, 34]);
    let packet = answer_packet(0x5556, b"\x07example\x03com\x00", 1, &[plain], &[]);
    let (same, did) = strip_ech(&packet).expect("strip");
    assert!(!did);
    assert_eq!(same, packet);
}

#[test]
fn ttl_clamping_bounds_both_directions() {
    let low = rr(&[0xc0, 0x0c], RTYPE_A, 5, &[93, 184, 216, 34]);
    let high = rr(&[0xc0, 0x0c], RTYPE_A, 86400, &[93, 184, 216, 35]);
    let mid = rr(&[0xc0, 0x0c], RTYPE_A, 300, &[93, 184, 216, 36]);
    let packet = answer_packet(0x6666, b"\x07example\x03com\x00", 1, &[low, high, mid], &[]);
    let clamped = clamp_answer_ttls(&packet, 30, 3600).expect("clamp");
    assert_eq!(clamped.len(), packet.len());
    let records = parse_answers(&clamped).expect("reparse");
    let ttls: Vec<u32> = records.iter().map(|record| record.ttl).collect();
    assert_eq!(ttls, vec![30, 3600, 300]);
    assert!(clamp_answer_ttls(&packet[..20], 30, 3600).is_none());
}

#[test]
fn soa_minimum_is_the_lesser_of_ttl_and_minimum() {
    let mname = b"\x02ns\x07example\x03com\x00";
    let rname = b"\x05admin\x07example\x03com\x00";
    let mut rdata = Vec::from(&mname[..]);
    rdata.extend_from_slice(rname);
    for value in [1u32, 7200, 3600, 1209600, 300] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    let soa = rr(&[0xc0, 0x0c], RTYPE_SOA, 3600, &rdata);
    let packet = answer_packet(0x7777, b"\x07example\x03com\x00", 1, &[], &[soa]);
    assert_eq!(soa_minimum(&packet), Some(300));
    let bare = answer_packet(0x7778, b"\x07example\x03com\x00", 1, &[], &[]);
    assert_eq!(soa_minimum(&bare), None);
}

#[test]
fn nxdomain_empty_and_sinkhole_answer_shapes() {
    let query = query_packet(0xabcd, b"\x07example\x03com\x00", 1);
    let nx = nxdomain_response(&query).expect("nxdomain");
    assert_eq!(&nx[0..2], &[0xab, 0xcd]);
    assert_eq!(nx[3] & 0x0f, 3);
    assert_eq!(&nx[12..], &query[12..]);

    let empty = empty_noerror(&query).expect("empty");
    assert_eq!(empty[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);

    let sink = sinkhole_response(&query, "192.0.2.1".parse().unwrap()).expect("sink");
    let records = parse_answers(&sink).expect("sink parses");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].rtype, RTYPE_A);
    assert_eq!(records[0].ttl, 5);
    assert_eq!(records[0].rdata, vec![192, 0, 2, 1]);

    // Family mismatch answers empty rather than fabricating.
    let mismatch = sinkhole_response(&query, "2001:db8::1".parse().unwrap()).expect("mismatch");
    assert_eq!(u16::from_be_bytes([mismatch[6], mismatch[7]]), 0);

    // AAAA query with a v6 sinkhole answers AAAA.
    let query6 = query_packet(0xabce, b"\x07example\x03com\x00", 28);
    let sink6 = sinkhole_response(&query6, "2001:db8::1".parse().unwrap()).expect("sink6");
    let records = parse_answers(&sink6).expect("sink6 parses");
    assert_eq!(records[0].rtype, RTYPE_AAAA);
    assert_eq!(records[0].rdata.len(), 16);
}

#[test]
fn special_answer_ips_cover_rebinding_ranges() {
    let special = [
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "::",
        "ff02::1",
        "fc00::1",
        "fe80::1",
    ];
    for address in special {
        let parsed: IpAddr = address.parse().unwrap();
        assert!(is_special_answer_ip(&parsed), "{address} must be special");
    }
    for address in ["93.184.216.34", "8.8.8.8", "2001:4860:4860::8888"] {
        let parsed: IpAddr = address.parse().unwrap();
        assert!(!is_special_answer_ip(&parsed), "{address} must be ordinary");
    }
    // CGNAT edges: 100.63 and 100.128 are outside 100.64/10.
    assert!(!is_special_answer_ip(&"100.63.0.1".parse().unwrap()));
    assert!(!is_special_answer_ip(&"100.128.0.1".parse().unwrap()));
    assert!(is_special_answer_ip(&"100.127.255.255".parse().unwrap()));
}

#[test]
fn malformed_answers_fail_closed() {
    let a = rr(&[0xc0, 0x0c], RTYPE_A, 300, &[93, 184, 216, 34]);
    let packet = answer_packet(0x8888, b"\x07example\x03com\x00", 1, &[a], &[]);
    let truncated = &packet[..packet.len() - 2];
    assert!(parse_answers(truncated).is_none());
    assert!(strip_ech(truncated).is_none());
    assert!(clamp_answer_ttls(truncated, 30, 3600).is_none());
    let bare = answer_packet(0x8889, b"\x07example\x03com\x00", 1, &[], &[]);
    assert_eq!(parse_answers(&bare).unwrap(), Vec::new());
}

#[test]
fn address_sniffing_covers_v4_and_v6() {
    let mut packet = query_packet(0x2222, b"\x07example\x03com\x00", 255);
    packet[7] = 0x02;
    packet.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
    ]);
    packet.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10, 0x20, 0x01, 0x0d,
        0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ]);
    let addresses = sniff_addresses(&packet);
    assert_eq!(addresses.len(), 2);
    assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(addresses.contains(&IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))));
    assert!(sniff_addresses(&packet[..12]).is_empty());
}
