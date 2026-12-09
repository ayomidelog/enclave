use std::fmt;

use super::http::peek_http;
use super::types::{ClientHello, PeekInvalid, Peeked, MAX_TLS_RECORD};

/// Peek at `data`, returning the verdict or how many total bytes the
/// current guess needs before it can decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeekResult {
    Done(Peeked),
    NeedMore(usize),
}

impl fmt::Display for PeekInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsRecordTooLong => write!(f, "TLS record exceeds 16 KiB"),
            Self::BadTls => write!(f, "malformed TLS handshake"),
            Self::HeadersTooLong => write!(f, "HTTP headers exceed 64 KiB"),
            Self::BadHttp => write!(f, "malformed HTTP request"),
        }
    }
}

/// Classify the buffered prefix. Empty input always wants more; the
/// proxy stops calling past its caps.
pub fn peek(data: &[u8]) -> PeekResult {
    if data.is_empty() {
        return PeekResult::NeedMore(1);
    }
    if data[0] == 0x16 {
        return peek_tls(data);
    }
    peek_http(data)
}

fn peek_tls(data: &[u8]) -> PeekResult {
    if data.len() < 5 {
        return PeekResult::NeedMore(5);
    }
    // Walk records, reassembling the first handshake message: legal
    // senders split long hellos across records, and refusing them
    // would block legitimate clients outright.
    let mut bodies: Vec<&[u8]> = Vec::new();
    let mut offset = 0;
    let mut hello_len: Option<usize> = None;
    loop {
        if data.len() < offset + 5 {
            return PeekResult::NeedMore(offset + 5);
        }
        if data[offset] != 0x16 {
            return PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls));
        }
        let length = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        if offset + 5 + length > MAX_TLS_RECORD {
            return PeekResult::Done(Peeked::Invalid(PeekInvalid::TlsRecordTooLong));
        }
        if data.len() < offset + 5 + length {
            return PeekResult::NeedMore(offset + 5 + length);
        }
        bodies.push(&data[offset + 5..offset + 5 + length]);
        offset += 5 + length;
        let assembled: usize = bodies.iter().map(|body| body.len()).sum();
        if hello_len.is_none() {
            if assembled < 4 {
                continue;
            }
            let head: Vec<u8> = bodies.concat();
            if head[0] != 1 {
                return PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls));
            }
            hello_len = Some(u24(&head[1..4]) as usize);
        }
        if let Some(needed) = hello_len {
            if assembled >= needed + 4 {
                let bytes: Vec<u8> = bodies.concat();
                return match parse_client_hello(&bytes) {
                    Ok(hello) => PeekResult::Done(Peeked::Tls(hello)),
                    Err(_) => PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls)),
                };
            }
        }
    }
}

fn u24(bytes: &[u8]) -> u32 {
    ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | bytes[2] as u32
}

/// Parse one handshake message, which must be a complete ClientHello.
/// The caller reassembles record-layer fragmentation first, so this
/// sees the whole message or nothing.
fn parse_client_hello(body: &[u8]) -> Result<ClientHello, ()> {
    let mut cursor = Cursor::new(body);
    if cursor.byte()? != 1 {
        return Err(());
    }
    let hello_len = cursor.u24()? as usize;
    if hello_len > cursor.remaining() {
        return Err(());
    }
    // Narrow to the handshake body so trailing garbage cannot smuggle
    // extensions past the parser.
    let mut cursor = Cursor::new(&body[cursor.pos..cursor.pos + hello_len]);
    cursor.skip(2)?; // legacy version
    cursor.skip(32)?; // random
    let session_len = cursor.byte()? as usize;
    cursor.skip(session_len)?;
    let suites_len = cursor.u16()? as usize;
    cursor.skip(suites_len)?;
    let legacy_compression_len = cursor.byte()? as usize;
    cursor.skip(legacy_compression_len)?;
    let mut hello = ClientHello::default();
    if cursor.remaining() == 0 {
        return Ok(hello);
    }
    let extensions_len = cursor.u16()? as usize;
    if extensions_len > cursor.remaining() {
        return Err(());
    }
    let end = cursor.pos + extensions_len;
    while cursor.pos < end {
        let extension = cursor.u16()?;
        let length = cursor.u16()? as usize;
        let data = cursor.bytes(length)?;
        match extension {
            // server_name
            0 => {
                hello.sni = parse_sni(data);
            }
            // application_layer_protocol_negotiation
            16 => {
                hello.alpn = parse_alpn(data);
            }
            // encrypted_client_hello (RFC 9298)
            0xfe0d => {
                hello.has_ech = true;
            }
            _ => {}
        }
    }
    if cursor.pos != end {
        return Err(());
    }
    Ok(hello)
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut cursor = Cursor::new(data);
    let list_len = cursor.u16().ok()? as usize;
    if list_len > cursor.remaining() || list_len == 0 {
        return None;
    }
    let end = cursor.pos + list_len;
    let mut first: Option<String> = None;
    while cursor.pos < end {
        let name_type = cursor.byte().ok()?;
        let name_len = cursor.u16().ok()? as usize;
        let name = cursor.bytes(name_len).ok()?;
        if name_type != 0 || name.is_empty() {
            continue;
        }
        // The first host_name wins; later ones are ignored rather than
        // letting a second entry smuggle a different name past the log.
        if first.is_none() {
            first = String::from_utf8(name.to_vec())
                .ok()
                .filter(|name| !name.is_empty());
        }
    }
    if cursor.pos != end {
        return None;
    }
    first
}

fn parse_alpn(data: &[u8]) -> Vec<String> {
    let mut cursor = Cursor::new(data);
    let Ok(total) = cursor.u16() else {
        return Vec::new();
    };
    let total = total as usize;
    if total > cursor.remaining() {
        return Vec::new();
    }
    let end = cursor.pos + total;
    let mut protocols = Vec::new();
    while cursor.pos < end {
        let Ok(length) = cursor.byte() else {
            return Vec::new();
        };
        let Ok(name) = cursor.bytes(length as usize) else {
            return Vec::new();
        };
        if let Ok(protocol) = String::from_utf8(name.to_vec()) {
            protocols.push(protocol);
        }
    }
    if cursor.pos != end {
        return Vec::new();
    }
    protocols
}

/// Minimal bounds-checked cursor over the handshake bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn byte(&mut self) -> Result<u8, ()> {
        if self.pos >= self.bytes.len() {
            return Err(());
        }
        let value = self.bytes[self.pos];
        self.pos += 1;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, ()> {
        if self.remaining() < 2 {
            return Err(());
        }
        let value = u16::from_be_bytes([self.bytes[self.pos], self.bytes[self.pos + 1]]);
        self.pos += 2;
        Ok(value)
    }

    fn u24(&mut self) -> Result<u32, ()> {
        if self.remaining() < 3 {
            return Err(());
        }
        let value = u32::from_be_bytes([
            0,
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
        ]);
        self.pos += 3;
        Ok(value)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], ()> {
        if self.remaining() < length {
            return Err(());
        }
        let value = &self.bytes[self.pos..self.pos + length];
        self.pos += length;
        Ok(value)
    }

    fn skip(&mut self, length: usize) -> Result<(), ()> {
        self.bytes(length).map(|_| ())
    }
}
