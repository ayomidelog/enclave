use super::*;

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
