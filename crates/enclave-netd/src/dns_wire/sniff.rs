use super::*;

/// An IPv4 answer with its record TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    pub address: Ipv4Addr,
    pub ttl_secs: u32,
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
