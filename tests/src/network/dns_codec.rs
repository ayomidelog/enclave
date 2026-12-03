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
