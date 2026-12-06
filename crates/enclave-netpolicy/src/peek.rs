//! First-bytes protocol peek for the transparent proxy.
//!
//! Detection is by content, never by port: a TLS ClientHello on port 80
//! is TLS, and anything that is neither TLS nor HTTP is unknown. The
//! proxy buffers bytes and re-peeks; `NeedMore` names how many more the
//! current guess needs, bounded so a slow-loris sender cannot hold a
//! connection past the handshake deadline with drips.
//!
//! Three outcomes, three treatments: `Tls`/`Http` carry the parsed host
//! for a policy decision; `Unknown` defers to the `unknown_protocol`
//! knob; `Invalid` is malformed on purpose-looking input (over-long
//! records, ambiguous framing) and denies outright.

use std::fmt;

/// Hard cap on one TLS record's declared length: 16 KiB of payload plus
/// the 5-byte header.
pub const MAX_TLS_RECORD: usize = 16 * 1024 + 5;
/// Hard cap on the HTTP header block the proxy will buffer.
pub const MAX_HTTP_HEADERS: usize = 64 * 1024;

/// What the buffered prefix turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peeked {
    Tls(ClientHello),
    Http(HttpRequestLine),
    /// Neither TLS nor HTTP by first bytes. Not an attack verdict: the
    /// `unknown_protocol` knob decides.
    Unknown,
    /// Malformed TLS or HTTP framing: over-limit lengths, ambiguous
    /// headers, bad names. Denies outright.
    Invalid(PeekInvalid),
}

/// Why a peek judged its input malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeekInvalid {
    TlsRecordTooLong,
    TruncatedTls,
    BadTls,
    HeadersTooLong,
    BadHttp,
}

/// The ClientHello fields policy needs. `sni` is the cleartext name,
/// which is the outer (front) name when ECH is present.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub has_ech: bool,
}

/// The HTTP request line plus the one header policy reads. `target`
/// is the raw request target (origin-form path, for deny-page display;
/// query strings are stripped at render, never logged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestLine {
    pub method: String,
    pub target: String,
    pub host: Option<String>,
}

/// One framed HTTP request head: the request line plus the framing
/// headers the T4 pump needs to find the body's end. Values carry the
/// same strictness as the peek (no obs-fold, no duplicate Host or
/// Content-Length, no CL+Transfer-Encoding mix); anything the pump
/// cannot frame fails closed rather than guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHead {
    pub method: String,
    pub target: String,
    pub host: Option<String>,
    /// Single Content-Length, when present and purely numeric.
    pub content_length: Option<u64>,
    /// Transfer-Encoding is exactly one `chunked` token.
    pub chunked: bool,
    /// A `close` connection token (request or response).
    pub connection_close: bool,
    /// Upgrade header value, when present.
    pub upgrade: Option<String>,
}

/// One framed HTTP response head. Status lines carry no policy
/// headers, only framing (plus 101 detection for the switch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseHead {
    pub status: u16,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub connection_close: bool,
}

/// Parse one request head from the buffer front. `Ok(None)` means the
/// terminator has not arrived yet (the caller reads more, bounded by
/// [`MAX_HTTP_HEADERS`]); `Err` is malformed or over the cap. Returns
/// the head plus the bytes it consumed.
pub fn parse_request_head(buffer: &[u8]) -> Result<Option<(HttpHead, usize)>, PeekInvalid> {
    let Some(end) = find_headers_end(buffer) else {
        if buffer.len() > MAX_HTTP_HEADERS {
            return Err(PeekInvalid::HeadersTooLong);
        }
        return Ok(None);
    };
    if end > MAX_HTTP_HEADERS {
        return Err(PeekInvalid::HeadersTooLong);
    }
    parse_head(&buffer[..end]).map(|head| Some((head, end)))
}

/// Parse one response head, mirroring request strictness. `Ok(None)`
/// means the terminator has not arrived yet.
pub fn parse_response_head(
    buffer: &[u8],
) -> Result<Option<(HttpResponseHead, usize)>, PeekInvalid> {
    let Some(end) = find_headers_end(buffer) else {
        if buffer.len() > MAX_HTTP_HEADERS {
            return Err(PeekInvalid::HeadersTooLong);
        }
        return Ok(None);
    };
    if end > MAX_HTTP_HEADERS {
        return Err(PeekInvalid::HeadersTooLong);
    }
    let text = std::str::from_utf8(&buffer[..end]).map_err(|_| PeekInvalid::BadHttp)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(PeekInvalid::BadHttp)?;
    let mut parts = status_line.split(' ');
    let version = parts.next().ok_or(PeekInvalid::BadHttp)?;
    let code = parts.next().ok_or(PeekInvalid::BadHttp)?;
    // The reason phrase may be empty, but its separator must exist.
    parts.next().ok_or(PeekInvalid::BadHttp)?;
    if !version.starts_with("HTTP/") {
        return Err(PeekInvalid::BadHttp);
    }
    let status: u16 = code.parse().map_err(|_| PeekInvalid::BadHttp)?;
    let framed = parse_framing(lines)?;
    Ok(Some((
        HttpResponseHead {
            status,
            content_length: framed.content_length,
            chunked: framed.chunked,
            connection_close: framed.connection_close,
        },
        end,
    )))
}

fn parse_head(buffer: &[u8]) -> Result<HttpHead, PeekInvalid> {
    let text = std::str::from_utf8(buffer).map_err(|_| PeekInvalid::BadHttp)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(PeekInvalid::BadHttp)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(PeekInvalid::BadHttp)?;
    let target = parts.next().ok_or(PeekInvalid::BadHttp)?;
    let version = parts.next().ok_or(PeekInvalid::BadHttp)?;
    if parts.next().is_some() {
        return Err(PeekInvalid::BadHttp);
    }
    if method.is_empty() || !method.bytes().all(is_token) {
        return Err(PeekInvalid::BadHttp);
    }
    if target.is_empty() || target.contains([' ', '\t']) {
        return Err(PeekInvalid::BadHttp);
    }
    if !version.starts_with("HTTP/") {
        return Err(PeekInvalid::BadHttp);
    }
    let mut head = HttpHead {
        method: method.to_string(),
        target: target.to_string(),
        host: None,
        content_length: None,
        chunked: false,
        connection_close: false,
        upgrade: None,
    };
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // obs-fold: a continuation line is ambiguity, not folding.
        if line.starts_with([' ', '\t']) {
            return Err(PeekInvalid::BadHttp);
        }
        let (name, value) = line.split_once(':').ok_or(PeekInvalid::BadHttp)?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(PeekInvalid::BadHttp);
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if head.host.is_some() || value.is_empty() {
                return Err(PeekInvalid::BadHttp);
            }
            head.host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("upgrade") {
            if value.is_empty() {
                return Err(PeekInvalid::BadHttp);
            }
            head.upgrade = Some(value.to_string());
        } else {
            apply_framing_header(head_framing(&mut head), name, value)?;
        }
    }
    if head.content_length.is_some() && head.chunked {
        return Err(PeekInvalid::BadHttp);
    }
    Ok(head)
}

/// The framing subset of a request head, shared with responses.
struct Framing<'a> {
    content_length: &'a mut Option<u64>,
    chunked: &'a mut bool,
    connection_close: &'a mut bool,
}

fn head_framing(head: &mut HttpHead) -> Framing<'_> {
    Framing {
        content_length: &mut head.content_length,
        chunked: &mut head.chunked,
        connection_close: &mut head.connection_close,
    }
}

struct Framed {
    content_length: Option<u64>,
    chunked: bool,
    connection_close: bool,
}

fn parse_framing<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Framed, PeekInvalid> {
    let mut framed = Framed {
        content_length: None,
        chunked: false,
        connection_close: false,
    };
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(PeekInvalid::BadHttp);
        }
        let (name, value) = line.split_once(':').ok_or(PeekInvalid::BadHttp)?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(PeekInvalid::BadHttp);
        }
        apply_framing_header(
            Framing {
                content_length: &mut framed.content_length,
                chunked: &mut framed.chunked,
                connection_close: &mut framed.connection_close,
            },
            name,
            value.trim(),
        )?;
    }
    if framed.content_length.is_some() && framed.chunked {
        return Err(PeekInvalid::BadHttp);
    }
    Ok(framed)
}

fn apply_framing_header(framing: Framing<'_>, name: &str, value: &str) -> Result<(), PeekInvalid> {
    if name.eq_ignore_ascii_case("content-length") {
        // Duplicate lengths disagree-or-not are both smuggling
        // vectors; purely numeric alone parses.
        if framing.content_length.is_some()
            || value.is_empty()
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(PeekInvalid::BadHttp);
        }
        let length: u64 = value.parse().map_err(|_| PeekInvalid::BadHttp)?;
        *framing.content_length = Some(length);
    } else if name.eq_ignore_ascii_case("transfer-encoding") {
        if *framing.chunked {
            return Err(PeekInvalid::BadHttp);
        }
        // Only bare `chunked` is frameable; anything else (gzip,
        // multiple codings) fails closed rather than guessing where
        // the body ends.
        if !value.eq_ignore_ascii_case("chunked") {
            return Err(PeekInvalid::BadHttp);
        }
        *framing.chunked = true;
    } else if name.eq_ignore_ascii_case("connection") {
        for token in value.split(',').map(str::trim) {
            if token.eq_ignore_ascii_case("close") {
                *framing.connection_close = true;
            }
        }
    }
    Ok(())
}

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
            Self::TruncatedTls => write!(f, "truncated TLS handshake"),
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

fn peek_http(data: &[u8]) -> PeekResult {
    // Not TLS (first byte differs) and not plausibly HTTP either: HTTP
    // methods are uppercase tokens, so anything else is unknown rather
    // than malformed.
    if !data[0].is_ascii_uppercase() {
        return PeekResult::Done(Peeked::Unknown);
    }
    let Some(end) = find_headers_end(data) else {
        if data.len() > MAX_HTTP_HEADERS {
            return PeekResult::Done(Peeked::Invalid(PeekInvalid::HeadersTooLong));
        }
        // A complete first line sorts now: no space means some other
        // protocol (SSH banners), which the knob judges; spaces mean an
        // HTTP attempt, which must parse once the headers arrive — but a
        // first line that already fails the request shape is malformed,
        // not unknown, so it rejects without waiting for headers.
        if let Some(line_end) = find_line_end(data) {
            let line = &data[..line_end];
            if !line.contains(&b' ') {
                return PeekResult::Done(Peeked::Unknown);
            }
            if !looks_like_request_line(line) {
                return PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp));
            }
        }
        // Ask for one more byte past the buffer; the proxy caps the total.
        return PeekResult::NeedMore(data.len() + 1);
    };
    if end > MAX_HTTP_HEADERS {
        return PeekResult::Done(Peeked::Invalid(PeekInvalid::HeadersTooLong));
    }
    match parse_http_head(&data[..end]) {
        Ok(request) => PeekResult::Done(Peeked::Http(request)),
        Err(()) => PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp)),
    }
}

/// Offset just past the header terminator, if the buffer holds one.
fn find_headers_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// End of the first line, if the buffer holds its terminator.
fn find_line_end(data: &[u8]) -> Option<usize> {
    data.windows(2)
        .position(|window| window == b"\r\n")
        .map(|pos| pos + 2)
}

/// Split and validate a request line: three space-separated parts,
/// a token method, a target without spaces or tabs, an HTTP version.
/// Shared by the early peek (which only needs yes/no) and the full
/// head parse, so the two can never disagree on shape.
fn split_request_line(line: &[u8]) -> Option<(&str, &str, &str)> {
    let text = std::str::from_utf8(line).ok()?;
    let mut parts = text.trim_end().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if method.is_empty() || !method.bytes().all(is_token) {
        return None;
    }
    if target.is_empty() || target.contains([' ', '\t']) {
        return None;
    }
    if !version.starts_with("HTTP/") {
        return None;
    }
    Some((method, target, version))
}

/// Whether the first line could open an HTTP request. Anything else
/// is some other protocol, not malformed HTTP.
fn looks_like_request_line(line: &[u8]) -> bool {
    split_request_line(line).is_some()
}

fn parse_http_head(head: &[u8]) -> Result<HttpRequestLine, ()> {
    let text = std::str::from_utf8(head).map_err(|_| ())?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    let (method, target, _version) = split_request_line(request_line.as_bytes()).ok_or(())?;
    let mut host: Option<String> = None;
    let mut saw_content_length = false;
    let mut saw_transfer_encoding = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // obs-fold: a continuation line is ambiguity, not folding.
        if line.starts_with([' ', '\t']) {
            return Err(());
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(());
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            // Two Host headers disagreeing is smuggling; agreeing is still
            // malformed enough to reject.
            if host.is_some() {
                return Err(());
            }
            if value.is_empty() {
                return Err(());
            }
            host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-length") {
            if saw_content_length {
                return Err(());
            }
            saw_content_length = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding {
                return Err(());
            }
            saw_transfer_encoding = true;
        }
    }
    if saw_content_length && saw_transfer_encoding {
        return Err(());
    }
    Ok(HttpRequestLine {
        method: method.to_string(),
        target: target.to_string(),
        host,
    })
}

/// RFC 7230 token byte, minus the separator list.
fn is_token(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
            | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One TLS record wrapping `body` as a handshake message.
    fn record(body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x16, 0x03, 0x01];
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(body);
        packet
    }

    #[test]
    fn hellos_split_across_records_reassemble() {
        let hello = client_hello(Some("frag.test"), &[]);
        let body = &hello[5..];
        let cut = body.len() / 2;
        let mut fragmented = record(&body[..cut]);
        fragmented.extend_from_slice(&record(&body[cut..]));
        match peek(&fragmented) {
            PeekResult::Done(Peeked::Tls(parsed)) => {
                assert_eq!(parsed.sni.as_deref(), Some("frag.test"));
            }
            other => panic!("fragmented hello must reassemble, got {other:?}"),
        }
        // A partial second record asks for more rather than failing.
        match peek(&fragmented[..fragmented.len() - 3]) {
            PeekResult::NeedMore(_) => {}
            other => panic!("truncated fragment must ask for more, got {other:?}"),
        }
    }

    /// A ClientHello offering `sni` with optional extra extensions.
    fn client_hello(sni: Option<&str>, extra_extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![0x00];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entry);
            extensions.extend_from_slice(&0u16.to_be_bytes());
            extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&list);
        }
        for (kind, data) in extra_extensions {
            extensions.extend_from_slice(&kind.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        }
        let mut body = vec![0x01];
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0x11; 32]);
        hello.push(0x00);
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hello.push(0x01);
        hello.push(0x00);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        let length = hello.len() as u32;
        body.extend_from_slice(&length.to_be_bytes()[1..]);
        body.extend_from_slice(&hello);
        record(&body)
    }

    fn alpn_extension(protocols: &[&str]) -> (u16, Vec<u8>) {
        let mut names = Vec::new();
        for protocol in protocols {
            names.push(protocol.len() as u8);
            names.extend_from_slice(protocol.as_bytes());
        }
        let mut data = (names.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&names);
        (16, data)
    }

    #[test]
    fn tls_sni_alpn_and_ech_parse() {
        let packet = client_hello(Some("example.com"), &[alpn_extension(&["h2", "http/1.1"])]);
        match peek(&packet) {
            PeekResult::Done(Peeked::Tls(hello)) => {
                assert_eq!(hello.sni.as_deref(), Some("example.com"));
                assert_eq!(hello.alpn, vec!["h2", "http/1.1"]);
                assert!(!hello.has_ech);
            }
            other => panic!("expected TLS, got {other:?}"),
        }
        let ech = client_hello(Some("front.example"), &[(0xfe0d, vec![0x00, 0x01])]);
        match peek(&ech) {
            PeekResult::Done(Peeked::Tls(hello)) => {
                assert_eq!(hello.sni.as_deref(), Some("front.example"));
                assert!(hello.has_ech);
            }
            other => panic!("expected TLS+ECH, got {other:?}"),
        }
        let bare = client_hello(None, &[]);
        match peek(&bare) {
            PeekResult::Done(Peeked::Tls(hello)) => {
                assert!(hello.sni.is_none());
                assert!(!hello.has_ech);
            }
            other => panic!("expected bare TLS, got {other:?}"),
        }
    }

    #[test]
    fn tls_needs_more_until_the_record_completes() {
        let packet = client_hello(Some("example.com"), &[]);
        assert_eq!(peek(&[]), PeekResult::NeedMore(1));
        assert_eq!(peek(&packet[..3]), PeekResult::NeedMore(5));
        assert_eq!(peek(&packet[..10]), PeekResult::NeedMore(packet.len()));
        assert!(matches!(peek(&packet), PeekResult::Done(Peeked::Tls(_))));
    }

    #[test]
    fn tls_overlong_and_truncated_records_reject() {
        let mut huge = vec![0x16, 0x03, 0x01, 0x50, 0x00];
        huge.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            peek(&huge),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::TlsRecordTooLong))
        );
        // Not a handshake message.
        let alert = record(&[0x15, 0x00, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(
            peek(&alert),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
        );
        // Truncated mid-hello: framing intact, so ask for the rest.
        let packet = client_hello(Some("example.com"), &[]);
        let mut cut = packet.clone();
        cut.truncate(cut.len() - 4);
        assert!(matches!(peek(&cut), PeekResult::NeedMore(_)));
        // A non-hello handshake type in a complete record is malformed.
        let mut wrong_type = packet;
        wrong_type[5] = 0x02;
        assert_eq!(
            peek(&wrong_type),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
        );
        // An extensions length running past the body is malformed too.
        let bare = client_hello(None, &[]);
        let mut overlong = bare.clone();
        let at = overlong.len() - 2;
        overlong[at] = 0xff;
        overlong[at + 1] = 0xff;
        assert_eq!(
            peek(&overlong),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
        );
    }

    #[test]
    fn http_method_and_host_parse_incrementally() {
        let head = b"GET /a?b=c HTTP/1.1\r\nHost: example.com:8080\r\nX-T: 1\r\n\r\n";
        assert_eq!(peek(&[]), PeekResult::NeedMore(1));
        assert!(matches!(peek(&head[..20]), PeekResult::NeedMore(_)));
        match peek(head) {
            PeekResult::Done(Peeked::Http(request)) => {
                assert_eq!(request.method, "GET");
                assert_eq!(request.target, "/a?b=c");
                assert_eq!(request.host.as_deref(), Some("example.com:8080"));
            }
            other => panic!("expected HTTP, got {other:?}"),
        }
        let no_host = b"GET / HTTP/1.0\r\n\r\n";
        match peek(no_host) {
            PeekResult::Done(Peeked::Http(request)) => {
                assert!(request.host.is_none());
            }
            other => panic!("expected hostless HTTP, got {other:?}"),
        }
    }

    #[test]
    fn http_ambiguities_reject() {
        for raw in [
            // Two Host headers.
            "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
            // obs-fold continuation.
            "GET / HTTP/1.1\r\nHost: a.example\r\n folded\r\n\r\n",
            // Content-Length plus Transfer-Encoding.
            "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            // Doubled Content-Length.
            "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            // Bad header name.
            "GET / HTTP/1.1\r\nHo st: a.example\r\n\r\n",
            // Bad request line.
            "GET  HTTP/1.1\r\nHost: a.example\r\n\r\n",
        ] {
            assert_eq!(
                peek(raw.as_bytes()),
                PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp)),
                "{raw:?}"
            );
        }
        let mut big = b"GET / HTTP/1.1\r\nHost: a.example\r\nX-Pad: ".to_vec();
        big.resize(big.len() + MAX_HTTP_HEADERS, b'x');
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            peek(&big),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::HeadersTooLong))
        );
    }

    #[test]
    fn neither_tls_nor_http_is_unknown() {
        // SSH banner, random bytes, lowercase method: unknown, not invalid.
        assert_eq!(
            peek(b"SSH-2.0-OpenSSH\r\n"),
            PeekResult::Done(Peeked::Unknown)
        );
        assert_eq!(peek(&[0x00, 0x01, 0x02]), PeekResult::Done(Peeked::Unknown));
        assert_eq!(
            peek(b"get / HTTP/1.1\r\n\r\n"),
            PeekResult::Done(Peeked::Unknown)
        );
        // A spaced first line that cannot parse is malformed, whether or
        // not the headers have arrived yet.
        assert_eq!(
            peek(b"GET  HTTP/1.1\r\n"),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp))
        );
        // A well-shaped first line waits for its headers.
        assert!(matches!(
            peek(b"GET / HTTP/1.1\r\n"),
            PeekResult::NeedMore(_)
        ));
    }

    #[test]
    fn framing_heads_carry_lengths_and_tokens() {
        let (head, used) =
            parse_request_head(b"POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Length: 12\r\n\r\n")
                .expect("parses")
                .expect("complete");
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/a");
        assert_eq!(head.host.as_deref(), Some("h.test"));
        assert_eq!(head.content_length, Some(12));
        assert!(!head.chunked);
        assert!(!head.connection_close);
        assert_eq!(used, 54);
        let (head, _) =
            parse_request_head(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .expect("parses")
                .expect("complete");
        assert!(head.chunked);
        assert!(!head.connection_close);
        assert_eq!(head.upgrade.as_deref(), Some("websocket"));
        // Unterminated heads want more; over-cap heads refuse.
        assert!(parse_request_head(b"GET / HTTP/1.1\r\nHost: a")
            .expect("reads")
            .is_none());
        let mut big = b"GET / HTTP/1.1\r\n".to_vec();
        big.resize(big.len() + MAX_HTTP_HEADERS, b'x');
        assert_eq!(
            parse_request_head(&big).expect_err("too long"),
            PeekInvalid::HeadersTooLong
        );
    }

    #[test]
    fn framing_rejects_smuggling_shapes() {
        for raw in [
            // Duplicate and non-numeric lengths.
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n",
            // Length plus encoding; non-chunked encodings.
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            // Duplicate hosts and obs-fold, like the peek.
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",
        ] {
            assert_eq!(
                parse_request_head(raw.as_bytes()).expect_err(raw),
                PeekInvalid::BadHttp
            );
        }
    }

    #[test]
    fn response_heads_frame_status_and_length() {
        let (head, used) = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .expect("parses")
            .expect("complete");
        assert_eq!(head.status, 200);
        assert_eq!(head.content_length, Some(4));
        assert_eq!(used, 38);
        let (head, _) =
            parse_response_head(b"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n")
                .expect("parses")
                .expect("complete");
        assert_eq!(head.status, 101);
        assert!(parse_response_head(b"HTTP/1.1 200\r\n\r\n").is_err());
        assert!(parse_response_head(b"NOTASTATUS\r\n\r\n").is_err());
        assert!(parse_response_head(b"HTTP/1.1 200 OK\r\n")
            .expect("reads")
            .is_none());
    }
}
