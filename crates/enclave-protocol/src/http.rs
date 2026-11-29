use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
    Post,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

impl std::str::FromStr for Method {
    type Err = HttpError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "GET" => Ok(Self::Get),
            "PUT" => Ok(Self::Put),
            "POST" => Ok(Self::Post),
            "DELETE" => Ok(Self::Delete),
            _ => Err(HttpError::UnsupportedMethod(raw.to_string())),
        }
    }
}

#[derive(Debug)]
pub enum HttpError {
    Io(io::Error),
    Malformed(String),
    UnsupportedMethod(String),
    HeaderTooLarge,
    BodyTooLarge,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(formatter, "{err}"),
            Self::Malformed(message) => formatter.write_str(message),
            Self::UnsupportedMethod(method) => write!(formatter, "unsupported method {method}"),
            Self::HeaderTooLarge => formatter.write_str("request headers exceed the limit"),
            Self::BodyTooLarge => formatter.write_str("request body exceeds the limit"),
        }
    }
}

impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for HttpError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub target: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn parse<R: BufRead>(
        reader: &mut R,
        max_header_bytes: usize,
        max_body_bytes: usize,
    ) -> Result<Option<Self>, HttpError> {
        let mut header_bytes = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line)?;
            if read == 0 {
                return if header_bytes.is_empty() {
                    Ok(None)
                } else {
                    Err(HttpError::Malformed(
                        "request ended inside the headers".into(),
                    ))
                };
            }
            header_bytes.extend_from_slice(&line);
            if header_bytes.len() > max_header_bytes {
                return Err(HttpError::HeaderTooLarge);
            }
            if line == b"\r\n" || line == b"\n" {
                break;
            }
        }

        let text = std::str::from_utf8(&header_bytes)
            .map_err(|_| HttpError::Malformed("request headers are not valid UTF-8".into()))?;
        let mut lines = text
            .split_terminator(['\r', '\n'])
            .filter(|l| !l.is_empty());
        let request_line = lines
            .next()
            .ok_or_else(|| HttpError::Malformed("missing request line".into()))?;
        let mut parts = request_line.split_whitespace();
        let method: Method = parts
            .next()
            .ok_or_else(|| HttpError::Malformed("missing method".into()))?
            .parse()?;
        let target = parts
            .next()
            .ok_or_else(|| HttpError::Malformed("missing request target".into()))?;
        let version = parts
            .next()
            .ok_or_else(|| HttpError::Malformed("missing HTTP version".into()))?;
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(HttpError::Malformed(format!(
                "unsupported HTTP version {version}"
            )));
        }
        if !target.starts_with('/') {
            return Err(HttpError::Malformed(
                "request target must be an absolute path".into(),
            ));
        }

        let mut headers = BTreeMap::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| HttpError::Malformed(format!("invalid header line {line:?}")))?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() {
                return Err(HttpError::Malformed("empty header name".into()));
            }
            let value = value.trim().to_string();
            headers
                .entry(name)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&value);
                })
                .or_insert(value);
        }

        if let Some(encoding) = headers.get("transfer-encoding") {
            if !encoding.eq_ignore_ascii_case("identity") {
                return Err(HttpError::Malformed(
                    "chunked request bodies are not supported".into(),
                ));
            }
        }
        let body_len = headers
            .get("content-length")
            .map(|raw| {
                raw.parse::<usize>()
                    .map_err(|_| HttpError::Malformed("invalid Content-Length".into()))
            })
            .transpose()?
            .unwrap_or(0);
        if body_len > max_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }
        let mut body = vec![0; body_len];
        reader.read_exact(&mut body)?;

        let (path, query) = split_target(target);
        Ok(Some(Self {
            method,
            target: target.to_string(),
            path,
            query,
            headers,
            body,
        }))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn query_u64(&self, name: &str) -> Option<u64> {
        self.query.get(name)?.parse().ok()
    }
}

fn split_target(target: &str) -> (String, BTreeMap<String, String>) {
    let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let mut query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(key), percent_decode(value));
    }
    (percent_decode(path), query)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(value) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    output.push(value);
                    index += 3;
                } else {
                    output.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

impl HttpResponse {
    pub fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body,
            keep_alive: false,
        }
    }

    pub fn text(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into(),
            keep_alive: false,
        }
    }

    pub fn keep_alive(mut self) -> Self {
        self.keep_alive = true;
        self
    }

    pub fn write_to<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        write!(
            writer,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            self.status,
            reason_phrase(self.status),
            self.content_type,
            self.body.len(),
            if self.keep_alive {
                "keep-alive"
            } else {
                "close"
            }
        )?;
        writer.write_all(&self.body)?;
        writer.flush()
    }
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn read(raw: &[u8]) -> HttpRequest {
        HttpRequest::parse(&mut Cursor::new(raw), 4096, 4096)
            .expect("parse request")
            .expect("request")
    }

    #[test]
    fn parses_request_line_headers_query_and_body() {
        let request = read(
            b"PUT /v1/sandboxes/demo/workspaces/app?wait=running%20now HTTP/1.1\r\n\
              Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(request.method, Method::Put);
        assert_eq!(request.path, "/v1/sandboxes/demo/workspaces/app");
        assert_eq!(request.query["wait"], "running now");
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.body, b"{}");
    }

    #[test]
    fn rejects_oversized_and_chunked_bodies() {
        let err = HttpRequest::parse(
            &mut Cursor::new(b"POST /v1 HTTP/1.1\r\nContent-Length: 20\r\n\r\n"),
            4096,
            4,
        )
        .expect_err("body limit");
        assert!(matches!(err, HttpError::BodyTooLarge));

        let err = HttpRequest::parse(
            &mut Cursor::new(b"POST /v1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            4096,
            4096,
        )
        .expect_err("chunked");
        assert!(err.to_string().contains("chunked"));
    }

    #[test]
    fn empty_input_is_a_clean_close() {
        let request = HttpRequest::parse(&mut Cursor::new(b""), 4096, 4096).expect("parse");
        assert!(request.is_none());
    }
}
