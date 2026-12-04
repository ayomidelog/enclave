//! Minimal DNS packet handling shared by the forwarders.
//!
//! Both the legacy in-daemon proxy and `enclave-netd` forward raw queries
//! upstream and relay the answers, so they only need to read the question,
//! sniff answer addresses (following compression pointers), and build error
//! responses. Anything malformed is dropped rather than answered.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A parsed DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
}

/// An IPv4 answer with its record TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    pub address: Ipv4Addr,
    pub ttl_secs: u32,
}

/// Read the header id and first question of a query packet.
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    if u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return None;
    }
    let mut offset = 12;
    let name = read_name(packet, &mut offset)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    Some(Query { id, name, qtype })
}

/// Collect the A records in the answer section of a response packet.
pub fn sniff_a_records(packet: &[u8]) -> Vec<AddressRecord> {
    let mut records = Vec::new();
    if packet.len() < 12 {
        return records;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        if read_name(packet, &mut offset).is_none() || offset + 4 > packet.len() {
            return records;
        }
        offset += 4;
    }
    for _ in 0..answers {
        if read_name(packet, &mut offset).is_none() || offset + 10 > packet.len() {
            return records;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let length = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + length > packet.len() {
            return records;
        }
        if rtype == 1 && length == 4 {
            records.push(AddressRecord {
                address: Ipv4Addr::new(
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                ),
                ttl_secs: ttl,
            });
        }
        offset += length;
    }
    records
}

/// Collect the A and AAAA addresses in the answer section, for logging.
///
/// Unlike [`sniff_a_records`], this skips TTLs: the decision log records
/// which addresses a name resolved to, not how long they live.
pub fn sniff_addresses(packet: &[u8]) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    if packet.len() < 12 {
        return addresses;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        if read_name(packet, &mut offset).is_none() || offset + 4 > packet.len() {
            return addresses;
        }
        offset += 4;
    }
    for _ in 0..answers {
        if read_name(packet, &mut offset).is_none() || offset + 10 > packet.len() {
            return addresses;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let length = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + length > packet.len() {
            return addresses;
        }
        if rtype == 1 && length == 4 {
            addresses.push(IpAddr::V4(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            )));
        } else if rtype == 28 && length == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[offset..offset + 16]);
            addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        offset += length;
    }
    addresses
}

/// Build a REFUSED response echoing the query's id and question.
pub fn refused_response(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 5)
}

/// Build a SERVFAIL response echoing the query's id and question.
pub fn server_failure(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 2)
}

fn error_response(packet: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let mut offset = 12;
    read_name(packet, &mut offset)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let question_end = offset + 4;
    let mut response = Vec::with_capacity(question_end);
    response.extend_from_slice(&packet[0..2]);
    response.extend_from_slice(&[0x81, 0x80 | (rcode & 0x0f)]);
    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    response.extend_from_slice(&packet[12..question_end]);
    Some(response)
}

fn read_name(packet: &[u8], offset: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut position = *offset;
    let mut jumps = 0;
    let mut consumed = None;
    loop {
        if position >= packet.len() {
            return None;
        }
        let length = packet[position];
        if length & 0xc0 == 0xc0 {
            if position + 1 >= packet.len() || jumps >= 8 {
                return None;
            }
            if consumed.is_none() {
                consumed = Some(position + 2);
            }
            position = (((length & 0x3f) as usize) << 8) | (packet[position + 1] as usize);
            jumps += 1;
            continue;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        if length == 0 {
            *offset = consumed.unwrap_or(position + 1);
            return Some(labels.join("."));
        }
        position += 1;
        if position + length as usize > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[position..position + length as usize]).ok()?;
        labels.push(label.to_ascii_lowercase());
        position += length as usize;
    }
}

#[cfg(test)]
mod tests {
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
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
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

    #[test]
    fn address_sniffing_covers_v4_and_v6() {
        let mut packet = query_packet(0x2222, b"\x07example\x03com\x00", 255);
        packet[7] = 0x02;
        packet.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        packet.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10, 0x20, 0x01,
            0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        let addresses = sniff_addresses(&packet);
        assert_eq!(addresses.len(), 2);
        assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(addresses.contains(&IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))));
        assert!(sniff_addresses(&packet[..12]).is_empty());
    }
}
