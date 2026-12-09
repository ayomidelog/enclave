use super::*;

/// Build a REFUSED response echoing the query's id and question.
pub fn refused_response(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 5)
}

/// Build a SERVFAIL response echoing the query's id and question.
pub fn server_failure(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 2)
}

/// Build an NXDOMAIN response echoing the query's id and question.
pub fn nxdomain_response(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 3)
}

/// Build a FORMERR response echoing the query's id and question.
///
/// Only multi-question queries get this: stubs always send exactly one
/// question, and policy cannot attribute an answer to two names at once.
pub fn formerr_response(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 1)
}

/// The question count of a packet, when it has a header at all.
pub fn question_count(packet: &[u8]) -> Option<usize> {
    if packet.len() < 12 {
        return None;
    }
    Some(u16::from_be_bytes([packet[4], packet[5]]) as usize)
}

/// Build an empty NOERROR response echoing the query's id and question.
///
/// Used for AAAA suppression (no IPv6 egress) and for sinkholed names
/// queried for non-address types: the name is not an error, it just has
/// no data of that kind.
pub fn empty_noerror(packet: &[u8]) -> Option<Vec<u8>> {
    error_response(packet, 0)
}

/// Build a sinkhole answer: the configured address with TTL 5.
///
/// Only A queries get a v4 address and only AAAA queries a v6 one; any
/// other combination answers empty NOERROR rather than fabricating a
/// record of a type the client did not ask for.
pub fn sinkhole_response(packet: &[u8], addr: IpAddr) -> Option<Vec<u8>> {
    let query = parse_query(packet)?;
    let (rtype, rdata): (u16, Vec<u8>) = match (query.qtype, addr) {
        (RTYPE_A, IpAddr::V4(v4)) => (RTYPE_A, v4.octets().to_vec()),
        (RTYPE_AAAA, IpAddr::V6(v6)) => (RTYPE_AAAA, v6.octets().to_vec()),
        _ => return empty_noerror(packet),
    };
    let mut offset = 12;
    read_name(packet, &mut offset)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let question_end = offset + 4;
    let mut response = Vec::with_capacity(question_end + 16 + rdata.len());
    response.extend_from_slice(&packet[0..2]);
    response.extend_from_slice(&[0x81, 0x80]);
    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    response.extend_from_slice(&packet[12..question_end]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&rtype.to_be_bytes());
    response.extend_from_slice(&[0x00, 0x01]);
    response.extend_from_slice(&5u32.to_be_bytes());
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
    Some(response)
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
