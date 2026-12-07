use super::*;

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
