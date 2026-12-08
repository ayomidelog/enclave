use super::*;

/// A parsed DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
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

/// The rcode of a response packet (low 4 bits of flags), when the packet
/// is at least a header long.
pub fn rcode(packet: &[u8]) -> Option<u16> {
    packet
        .get(2..4)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) & 0x000F)
}

/// Build a minimal query for `name` with recursion desired. Used by
/// the explicit proxy's stub resolver: the query runs through the
/// real T2 in-process, so policy decides, collapses, and grants
/// before the proxy dials. `None` when the name does not encode
/// (empty label, over-long).
pub fn build_a_query(name: &str, id: u16) -> Option<Vec<u8>> {
    build_query(name, id, RTYPE_A)
}

/// The AAAA form, for dual-stack explicit dials.
pub fn build_aaaa_query(name: &str, id: u16) -> Option<Vec<u8>> {
    build_query(name, id, RTYPE_AAAA)
}

fn build_query(name: &str, id: u16, qtype: u16) -> Option<Vec<u8>> {
    let bare = name.strip_suffix('.').unwrap_or(name);
    if bare.is_empty() || bare.len() > 253 {
        return None;
    }
    let mut packet = Vec::with_capacity(32 + bare.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    for label in bare.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Some(packet)
}

/// Whether `packet` is a response to `query`: QR bit set, same transaction
/// id, and the first question identical (name case-insensitively, type).
/// Forwarders must not trust a datagram merely for arriving first.
pub fn is_response_to(packet: &[u8], query: &Query) -> bool {
    if packet.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != query.id {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return false;
    }
    if u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return false;
    }
    let mut offset = 12;
    let Some(name) = read_name(packet, &mut offset) else {
        return false;
    };
    if offset + 4 > packet.len() {
        return false;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    qtype == query.qtype
        && name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(query.name.trim_end_matches('.'))
}
