use super::*;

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
