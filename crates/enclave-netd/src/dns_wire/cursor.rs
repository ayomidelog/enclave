pub(crate) fn skip_record(packet: &[u8], offset: &mut usize) -> Option<()> {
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

pub(crate) fn read_name(packet: &[u8], offset: &mut usize) -> Option<String> {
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
