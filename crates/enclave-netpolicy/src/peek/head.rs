use super::http::{find_headers_end, is_token};
use super::types::{HttpHead, HttpResponseHead, PeekInvalid, MAX_HTTP_HEADERS};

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
