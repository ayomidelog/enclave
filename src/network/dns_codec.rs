//! Minimal DNS packet handling for the policy proxy.
//!
//! The proxy forwards raw queries upstream and relays the answers, so it only
//! needs to read the question, sniff A records out of answers (following
//! compression pointers), and build refusal responses. Anything malformed is
//! dropped rather than answered.

use std::net::Ipv4Addr;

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
#[path = "../../tests/src/network/dns_codec.rs"]
mod tests;
