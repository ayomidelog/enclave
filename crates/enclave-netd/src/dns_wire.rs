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

/// Validate a stub response (our id, QR set, RCODE zero) and collect
/// its A and AAAA addresses. Every address was vetted by T2 before
/// the reply, so no ownership check against the question is needed
/// here.
pub fn parse_stub_response_addrs(packet: &[u8], id: u16) -> Vec<IpAddr> {
    if !valid_stub(packet, id) {
        return Vec::new();
    }
    sniff_addresses(packet)
}

fn valid_stub(packet: &[u8], id: u16) -> bool {
    if packet.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != id {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    flags & 0x8000 != 0 && flags & 0x000f == 0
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

/// Resource-record types the policy layer interprets.
pub const RTYPE_A: u16 = 1;
pub const RTYPE_CNAME: u16 = 5;
pub const RTYPE_SOA: u16 = 6;
pub const RTYPE_AAAA: u16 = 28;
pub const RTYPE_SVCB: u16 = 64;
pub const RTYPE_HTTPS: u16 = 65;

/// SVCB/HTTPS parameter keys (RFC 9460) the policy layer interprets.
pub const SVC_PARAM_IPV4HINT: u16 = 4;
pub const SVC_PARAM_ECH: u16 = 5;
pub const SVC_PARAM_IPV6HINT: u16 = 6;
/// Private-use key an ECH parameter is renamed to when stripped. Unknown
/// keys must be ignored by clients, so renaming disables ECH without
/// changing any length — unlike deleting the parameter, this cannot disturb
/// compression pointers elsewhere in the packet.
pub const SVC_PARAM_STRIPPED_ECH: u16 = 65280;

/// Address hints and ECH presence parsed from one HTTPS/SVCB record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpsHints {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
    pub has_ech: bool,
}

/// One answer-section record with its wire offsets and interpreted rdata.
///
/// `ttl_offset` locates the record's TTL for clamping; `cname_target` and
/// `https` are resolved during the walk because both can hide behind
/// compression pointers that only make sense with the whole packet around.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRecord {
    pub owner: String,
    pub rtype: u16,
    pub ttl: u32,
    pub ttl_offset: usize,
    pub rdata: Vec<u8>,
    pub rdata_offset: usize,
    pub cname_target: Option<String>,
    pub https: Option<HttpsHints>,
}

/// Parse every record in the answer section.
///
/// `None` means the section is malformed; the caller must not relay the
/// packet (an upstream answer that cannot be read cannot be checked, so it
/// becomes SERVFAIL rather than a guess).
pub fn parse_answers(packet: &[u8]) -> Option<Vec<AnswerRecord>> {
    if packet.len() < 12 {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        if read_name(packet, &mut offset).is_none() || offset + 4 > packet.len() {
            return None;
        }
        offset += 4;
    }
    let mut records = Vec::with_capacity(answers);
    for _ in 0..answers {
        let owner = read_name(packet, &mut offset)?;
        if offset + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let length = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        let ttl_offset = offset + 4;
        offset += 10;
        if offset + length > packet.len() {
            return None;
        }
        let rdata_offset = offset;
        let rdata = packet[offset..offset + length].to_vec();
        let cname_target = if rtype == RTYPE_CNAME {
            let mut at = rdata_offset;
            Some(read_name(packet, &mut at)?)
        } else {
            None
        };
        let https = if rtype == RTYPE_SVCB || rtype == RTYPE_HTTPS {
            parse_svcb_params(packet, rdata_offset, length)
        } else {
            None
        };
        offset += length;
        records.push(AnswerRecord {
            owner,
            rtype,
            ttl,
            ttl_offset,
            rdata,
            rdata_offset,
            cname_target,
            https,
        });
    }
    Some(records)
}

/// Read the SVCB/HTTPS parameter list at an rdata range.
///
/// Returns `None` when the rdata is malformed; the record itself is still
/// usable (its hints are just unknown), so callers treat `None` as "no
/// hints", never as a packet failure.
fn parse_svcb_params(packet: &[u8], rdata: usize, length: usize) -> Option<HttpsHints> {
    if rdata + length > packet.len() || length < 2 {
        return None;
    }
    let end = rdata + length;
    if rdata + 2 >= end {
        return None;
    }
    let mut name_at = rdata + 2;
    read_name(packet, &mut name_at)?;
    if name_at > end {
        return None;
    }
    let mut at = name_at;
    let mut hints = HttpsHints::default();
    while at + 4 <= end {
        let key = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let size = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
        at += 4;
        if at + size > end {
            return None;
        }
        match key {
            SVC_PARAM_IPV4HINT => {
                if size % 4 != 0 {
                    return None;
                }
                for chunk in packet[at..at + size].chunks_exact(4) {
                    hints
                        .v4
                        .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            SVC_PARAM_IPV6HINT => {
                if size % 16 != 0 {
                    return None;
                }
                for chunk in packet[at..at + size].chunks_exact(16) {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(chunk);
                    hints.v6.push(Ipv6Addr::from(octets));
                }
            }
            SVC_PARAM_ECH => hints.has_ech = true,
            _ => {}
        }
        at += size;
    }
    if at != end {
        return None;
    }
    Some(hints)
}

/// Whether an answer address is special enough to distrust.
///
/// A public name resolving to one of these is either DNS rebinding or a
/// misconfiguration: loopback, unspecified, multicast, RFC1918, CGNAT,
/// link-local (which covers the cloud metadata address), or ULA.
pub fn is_special_answer_ip(address: &IpAddr) -> bool {
    is_unusable_answer_ip(address) || is_private_answer_ip(address)
}

/// Answers no stack can meaningfully dial: unspecified and
/// multicast. Always dropped (a 0.0.0.0 answer is a localhost
/// bypass in browsers, not a rebinding judgment call).
pub fn is_unusable_answer_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_unspecified() || address.is_multicast(),
        IpAddr::V6(address) => address.is_unspecified() || address.is_multicast(),
    }
}

/// Private answers: loopback, RFC1918, link-local (covering the
/// 169.254.169.254 metadata endpoint), ULA, and CGNAT (covering
/// 100.100.100.200). Dropped unless the policy disables private
/// blocking or a rule explicitly lists the CIDR.
pub fn is_private_answer_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || is_cgnat(address)
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

fn is_cgnat(address: &Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 0x40
}

/// Rewrite every answer-section TTL to `clamp(ttl, min_secs, max_secs)`.
///
/// The clamped TTL is what the cache, the wire answer, and the T1 set
/// timeout all derive from, so a client never holds an address longer than
/// the packet layer admits it. `None` means the packet is malformed.
pub fn clamp_answer_ttls(packet: &[u8], min_secs: u32, max_secs: u32) -> Option<Vec<u8>> {
    let records = parse_answers(packet)?;
    let mut rewritten = packet.to_vec();
    for record in &records {
        let clamped = record.ttl.clamp(min_secs, max_secs);
        let bytes = clamped.to_be_bytes();
        rewritten[record.ttl_offset..record.ttl_offset + 4].copy_from_slice(&bytes);
    }
    Some(rewritten)
}

/// Rename every ECH parameter in the answer section to a private-use key.
///
/// Clients must ignore unknown parameter keys, so the record stays valid
/// while ECH becomes unusable — ECH hints are stripped to discourage
/// ECH, implemented without moving a single byte. Returns the rewritten
/// packet and whether anything was stripped; `None` means malformed.
pub fn strip_ech(packet: &[u8]) -> Option<(Vec<u8>, bool)> {
    let records = parse_answers(packet)?;
    let mut rewritten = packet.to_vec();
    let mut stripped = false;
    'records: for record in &records {
        if record.rtype != RTYPE_SVCB && record.rtype != RTYPE_HTTPS {
            continue;
        }
        // A malformed parameter list only forfeits this record's strip:
        // the record offsets are already known-good from parse_answers,
        // so skipping cannot mis-walk into the next record.
        let end = record.rdata_offset + record.rdata.len();
        if record.rdata_offset + 2 >= end {
            continue;
        }
        let mut name_at = record.rdata_offset + 2;
        if read_name(packet, &mut name_at).is_none() || name_at > end {
            continue;
        }
        let mut at = name_at;
        while at + 4 <= end {
            let key = u16::from_be_bytes([packet[at], packet[at + 1]]);
            let size = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
            if key == SVC_PARAM_ECH {
                let renamed = SVC_PARAM_STRIPPED_ECH.to_be_bytes();
                rewritten[at..at + 2].copy_from_slice(&renamed);
                stripped = true;
            }
            at += 4;
            if at + size > end {
                continue 'records;
            }
            at += size;
        }
    }
    Some((rewritten, stripped))
}

/// The negative-cache TTL of a response: `min(SOA TTL, SOA minimum)`.
///
/// Follows RFC 2308 for the first SOA in the authority section. `None`
/// means there is no usable SOA and the caller falls back to a default.
pub fn soa_minimum(packet: &[u8]) -> Option<u32> {
    if packet.len() < 12 {
        return None;
    }
    let sections = [
        u16::from_be_bytes([packet[4], packet[5]]) as usize,
        u16::from_be_bytes([packet[6], packet[7]]) as usize,
        u16::from_be_bytes([packet[8], packet[9]]) as usize,
    ];
    let mut offset = 12;
    for _ in 0..sections[0] {
        if read_name(packet, &mut offset).is_none() || offset + 4 > packet.len() {
            return None;
        }
        offset += 4;
    }
    for _ in 0..sections[1] {
        skip_record(packet, &mut offset)?;
    }
    for _ in 0..sections[2] {
        read_name(packet, &mut offset)?;
        if offset + 10 > packet.len() {
            return None;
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
            return None;
        }
        if rtype == RTYPE_SOA {
            let mut at = offset;
            read_name(packet, &mut at)?;
            read_name(packet, &mut at)?;
            if at + 20 > offset + length {
                return None;
            }
            let minimum = u32::from_be_bytes([
                packet[at + 16],
                packet[at + 17],
                packet[at + 18],
                packet[at + 19],
            ]);
            return Some(ttl.min(minimum));
        }
        offset += length;
    }
    None
}

fn skip_record(packet: &[u8], offset: &mut usize) -> Option<()> {
    read_name(packet, offset)?;
    if *offset + 10 > packet.len() {
        return None;
    }
    let length = u16::from_be_bytes([packet[*offset + 8], packet[*offset + 9]]) as usize;
    *offset += 10;
    if *offset + length > packet.len() {
        return None;
    }
    *offset += length;
    Some(())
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
        response
            .extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x07");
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
