use super::core::PeekResult;
use super::types::{HttpRequestLine, PeekInvalid, Peeked, MAX_HTTP_HEADERS};

pub(crate) fn peek_http(data: &[u8]) -> PeekResult {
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
pub(crate) fn find_headers_end(data: &[u8]) -> Option<usize> {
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
pub(crate) fn is_token(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
            | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}
