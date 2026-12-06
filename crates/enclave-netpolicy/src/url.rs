//! URL ("link") patterns and request URLs (PRD 8.4).
//!
//! Patterns look like `https://github.com/ayomidelog/**` with `*` (one
//! segment), `**` (zero or more segments), and optional `?key=value`
//! conditions. Matching is dual-form: allows use the normalized request,
//! denies match on either the normalized or the raw form, so encoding
//! tricks can never bypass a deny (B14).

use std::fmt;
use std::net::IpAddr;

use super::name::{normalize_name, NormalizedName};
use super::pattern::{DomainPattern, PatternError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
    Any,
}

impl Scheme {
    fn default_port(self) -> Option<u16> {
        match self {
            Self::Http => Some(80),
            Self::Https => Some(443),
            Self::Any => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlError {
    Empty,
    BadScheme(String),
    MissingHost,
    BadHost(String),
    IpHost(String),
    BadPort(String),
    MissingPath,
    Fragment,
    Userinfo,
    Pattern(PatternError),
    MalformedEscape(String),
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "URL pattern is empty"),
            Self::BadScheme(scheme) => {
                write!(f, "scheme must be http, https, or *, got '{scheme}'")
            }
            Self::MissingHost => write!(f, "URL pattern has no host"),
            Self::BadHost(host) => write!(f, "invalid host '{host}'"),
            Self::IpHost(host) => write!(
                f,
                "URL patterns take domain hosts, not IPs ('{host}'); use a CIDR rule"
            ),
            Self::BadPort(port) => write!(f, "invalid port '{port}'"),
            Self::MissingPath => write!(f, "URL pattern needs a path (use /** for any path)"),
            Self::Fragment => write!(f, "URL fragments are never sent; remove '#...'"),
            Self::Userinfo => write!(f, "userinfo is not allowed in URL patterns"),
            Self::Pattern(error) => write!(f, "invalid host pattern: {error}"),
            Self::MalformedEscape(path) => {
                write!(f, "malformed percent-escape in path '{path}'")
            }
        }
    }
}

impl std::error::Error for UrlError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryCondition {
    pub key: String,
    pub value: String,
}

/// A parsed `urls = [...]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlPattern {
    pub scheme: Scheme,
    pub host: DomainPattern,
    pub port: Option<u16>,
    pub path: Vec<String>,
    pub query: Option<Vec<QueryCondition>>,
    /// `?` alone: the request must carry no query string.
    pub no_query: bool,
}

impl UrlPattern {
    pub fn parse(input: &str) -> Result<Self, UrlError> {
        let (head, query) = split_query(input)?;
        let (scheme, rest) = split_scheme(head)?;
        let (authority, path) = split_authority(rest)?;
        if authority.contains('@') {
            return Err(UrlError::Userinfo);
        }
        let (host_text, port) = split_port(authority)?;
        if host_text.is_empty() {
            return Err(UrlError::MissingHost);
        }
        if host_text.starts_with('[') || host_text.parse::<IpAddr>().is_ok() {
            return Err(UrlError::IpHost(host_text.to_string()));
        }
        let host = DomainPattern::parse(host_text).map_err(UrlError::Pattern)?;
        if path.is_empty() {
            return Err(UrlError::MissingPath);
        }
        let normalized_path = normalize_path_segments(path)?;
        let (query, no_query) = parse_query_pattern(query)?;
        Ok(Self {
            scheme,
            host,
            port,
            path: normalized_path,
            query,
            no_query,
        })
    }

    pub fn matches_normalized(&self, request: &RequestUrl) -> bool {
        self.matches_parts(request, &request.path)
    }

    pub fn matches_raw(&self, request: &RequestUrl) -> bool {
        self.matches_parts(request, &request.raw_path)
    }

    fn matches_parts(&self, request: &RequestUrl, path: &[String]) -> bool {
        if !scheme_matches(self.scheme, request.scheme) {
            return false;
        }
        let HostRef::Name(name) = &request.host else {
            return false;
        };
        if !self.host.matches(name) {
            return false;
        }
        if !port_matches(self.port, self.scheme, request.port, request.scheme) {
            return false;
        }
        if !match_segments(&self.path, path) {
            return false;
        }
        match (&self.query, self.no_query, &request.query) {
            (_, true, Some(pairs)) if !pairs.is_empty() => return false,
            (Some(conditions), _, query) => {
                for condition in conditions {
                    if !query_condition_matches(condition, query) {
                        return false;
                    }
                }
            }
            _ => {}
        }
        true
    }
}

fn scheme_matches(pattern: Scheme, request: RequestScheme) -> bool {
    matches!(
        (pattern, request),
        (Scheme::Http, RequestScheme::Http)
            | (Scheme::Https, RequestScheme::Https)
            | (Scheme::Any, _)
    )
}

fn port_matches(
    pattern_port: Option<u16>,
    pattern_scheme: Scheme,
    request_port: u16,
    request_scheme: RequestScheme,
) -> bool {
    match pattern_port {
        Some(port) => port == request_port,
        None => match pattern_scheme.default_port() {
            Some(port) => port == request_port,
            None => {
                request_port
                    == match request_scheme {
                        RequestScheme::Http => 80,
                        RequestScheme::Https => 443,
                    }
            }
        },
    }
}

fn query_condition_matches(
    condition: &QueryCondition,
    query: &Option<Vec<(String, String)>>,
) -> bool {
    let Some(pairs) = query else {
        return false;
    };
    pairs
        .iter()
        .any(|(key, value)| key == &condition.key && glob_match(&condition.value, value))
}

fn match_segments(pattern: &[String], path: &[String]) -> bool {
    match_segments_at(pattern, path, 0, 0)
}

fn match_segments_at(pattern: &[String], path: &[String], pi: usize, si: usize) -> bool {
    if pi == pattern.len() {
        return si == path.len();
    }
    if pattern[pi] == "**" {
        return (si..=path.len()).any(|skip| match_segments_at(pattern, path, pi + 1, skip));
    }
    if si == path.len() {
        return false;
    }
    if !match_segment(&pattern[pi], &path[si]) {
        return false;
    }
    match_segments_at(pattern, path, pi + 1, si + 1)
}

/// Single-segment match. A candidate carrying an encoded slash never matches
/// unless the pattern names `%2F` explicitly (PRD 8.4 ambiguity rule).
fn match_segment(pattern: &str, candidate: &str) -> bool {
    if pattern == "*" {
        return !has_encoded_slash(candidate);
    }
    if pattern.contains('*') {
        if !pattern.to_ascii_uppercase().contains("%2F") && has_encoded_slash(candidate) {
            return false;
        }
        return glob_match(pattern, candidate);
    }
    pattern == candidate
}

fn has_encoded_slash(segment: &str) -> bool {
    segment.to_ascii_uppercase().contains("%2F")
}

fn glob_match(pattern: &str, text: &str) -> bool {
    glob_at(pattern.as_bytes(), text.as_bytes())
}

fn glob_at(pattern: &[u8], text: &[u8]) -> bool {
    let mut pi = 0;
    let mut si = 0;
    let mut star = None;
    let mut star_match = 0;
    while si < text.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            star_match = si;
            pi += 1;
        } else if pi < pattern.len() && pattern[pi] == text[si] {
            pi += 1;
            si += 1;
        } else if let Some(star_pi) = star {
            star_match += 1;
            si = star_match;
            pi = star_pi + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn split_query(input: &str) -> Result<(&str, Option<&str>), UrlError> {
    if input.is_empty() {
        return Err(UrlError::Empty);
    }
    if input.contains('#') {
        return Err(UrlError::Fragment);
    }
    match input.split_once('?') {
        Some((head, query)) => Ok((head, Some(query))),
        None => Ok((input, None)),
    }
}

fn split_scheme(head: &str) -> Result<(Scheme, &str), UrlError> {
    let Some((scheme, rest)) = head.split_once("://") else {
        return Err(UrlError::BadScheme(String::new()));
    };
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        "*" => Scheme::Any,
        other => return Err(UrlError::BadScheme(other.to_string())),
    };
    Ok((scheme, rest))
}

fn split_authority(rest: &str) -> Result<(&str, &str), UrlError> {
    match rest.split_once('/') {
        Some((authority, _)) => Ok((authority, &rest[authority.len()..])),
        None => Ok((rest, "")),
    }
}

fn split_port(authority: &str) -> Result<(&str, Option<u16>), UrlError> {
    if let Some(bracket) = authority.strip_prefix('[') {
        let Some((host, rest)) = bracket.split_once(']') else {
            return Err(UrlError::BadPort(authority.to_string()));
        };
        let full_host = &authority[..host.len() + 2];
        return match rest.strip_prefix(':') {
            Some(port) if !port.is_empty() => port
                .parse::<u16>()
                .map(|port| (full_host, Some(port)))
                .map_err(|_| UrlError::BadPort(port.to_string())),
            Some(_) => Err(UrlError::BadPort(authority.to_string())),
            None => Ok((full_host, None)),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() => port
            .parse::<u16>()
            .map(|port| (host, Some(port)))
            .map_err(|_| UrlError::BadPort(port.to_string())),
        _ => Ok((authority, None)),
    }
}

fn parse_query_pattern(
    query: Option<&str>,
) -> Result<(Option<Vec<QueryCondition>>, bool), UrlError> {
    let Some(query) = query else {
        return Ok((None, false));
    };
    if query.is_empty() {
        return Ok((None, true));
    }
    let mut conditions = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        conditions.push(QueryCondition {
            key: decode_query_part(key),
            value: decode_query_part(value),
        });
    }
    Ok((Some(conditions), false))
}

/// Normalize a pattern path: dot segments resolved, duplicate slashes
/// collapsed, unreserved escapes decoded, remaining escapes uppercased.
fn normalize_path_segments(path: &str) -> Result<Vec<String>, UrlError> {
    let mut segments = Vec::new();
    for raw in path.split('/') {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            segments.pop();
            continue;
        }
        segments.push(decode_unreserved(raw)?);
    }
    if path == "/" {
        return Ok(Vec::new());
    }
    Ok(segments)
}

fn decode_unreserved(segment: &str) -> Result<String, UrlError> {
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            // Copy whole chars: pushing raw bytes corrupts multibyte
            // UTF-8 into mojibake. Index stays on a char boundary
            // (escapes are ASCII, chars advance by their own width).
            let ch = segment[index..].chars().next().expect("char boundary");
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(UrlError::MalformedEscape(segment.to_string()));
        }
        let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
            .map_err(|_| UrlError::MalformedEscape(segment.to_string()))?;
        let value = u8::from_str_radix(hex, 16)
            .map_err(|_| UrlError::MalformedEscape(segment.to_string()))?;
        if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
            out.push(value as char);
        } else {
            out.push('%');
            out.push_str(&hex.to_ascii_uppercase());
        }
        index += 3;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRef {
    Name(NormalizedName),
    Ip(IpAddr),
}

/// A workload request URL, parsed for matching. Patterns with domain hosts
/// never match the `Ip` form; CIDR rules cover those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestUrl {
    pub scheme: RequestScheme,
    pub host: HostRef,
    pub port: u16,
    pub path: Vec<String>,
    pub raw_path: Vec<String>,
    pub query: Option<Vec<(String, String)>>,
}

impl RequestUrl {
    pub fn path_string(&self) -> String {
        if self.path.is_empty() {
            return "/".to_string();
        }
        format!("/{}", self.path.join("/"))
    }

    pub fn parse(input: &str) -> Result<Self, UrlError> {
        Self::parse_impl(input)
    }

    pub fn parse_bytes(input: &[u8]) -> Result<Self, UrlError> {
        let text = std::str::from_utf8(input)
            .map_err(|_| UrlError::MalformedEscape(String::from_utf8_lossy(input).into_owned()))?;
        Self::parse_impl(text)
    }

    fn parse_impl(input: &str) -> Result<Self, UrlError> {
        let (head, query) = split_query(input)?;
        if head.is_empty() {
            return Err(UrlError::Empty);
        }
        let (scheme_text, rest) = head
            .split_once("://")
            .ok_or_else(|| UrlError::BadScheme(String::new()))?;
        let scheme = match scheme_text.to_ascii_lowercase().as_str() {
            "http" => RequestScheme::Http,
            "https" => RequestScheme::Https,
            other => return Err(UrlError::BadScheme(other.to_string())),
        };
        let (authority, path) = split_authority(rest)?;
        if authority.contains('@') {
            return Err(UrlError::Userinfo);
        }
        let (host_text, port) = split_port(authority)?;
        if host_text.is_empty() {
            return Err(UrlError::MissingHost);
        }
        let host = if let Some(ip) = parse_ip_host(host_text) {
            HostRef::Ip(ip)
        } else {
            HostRef::Name(
                normalize_name(host_text).map_err(|_| UrlError::BadHost(host_text.to_string()))?,
            )
        };
        let port = port.unwrap_or(match scheme {
            RequestScheme::Http => 80,
            RequestScheme::Https => 443,
        });
        // Raw keeps every segment anomaly (double slashes, dot
        // segments) for deny matching, except the leading empty from
        // the path's own slash, which would break all raw matches.
        let mut raw_path: Vec<String> = path.split('/').map(str::to_string).collect();
        if raw_path.first().is_some_and(|segment| segment.is_empty()) {
            raw_path.remove(0);
        }
        let path = if path.is_empty() {
            Vec::new()
        } else {
            normalize_path_segments(path)?
        };
        Ok(Self {
            scheme,
            host,
            port,
            path,
            raw_path,
            query: parse_request_query(query),
        })
    }
}

fn parse_ip_host(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner.parse().ok();
    }
    host.parse().ok()
}

fn parse_request_query(query: Option<&str>) -> Option<Vec<(String, String)>> {
    let query = query?;
    let mut pairs = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        pairs.push((decode_query_part(key), decode_query_part(value)));
    }
    Some(pairs)
}

fn decode_query_part(part: &str) -> String {
    let bytes = part.as_bytes();
    let mut out = String::with_capacity(part.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'+' {
            out.push(' ');
            index += 1;
            continue;
        }
        if bytes[index] != b'%' || index + 2 >= bytes.len() {
            out.push(bytes[index] as char);
            index += 1;
            continue;
        }
        match u8::from_str_radix(&part[index + 1..index + 3], 16) {
            Ok(value) => {
                out.push(value as char);
                index += 3;
            }
            Err(_) => {
                out.push(bytes[index] as char);
                index += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(input: &str) -> RequestUrl {
        RequestUrl::parse(input).unwrap()
    }

    #[test]
    fn appendix_a_and_c_cases() {
        let org = UrlPattern::parse("https://github.com/ayomidelog/**").unwrap();
        assert!(org.matches_normalized(&request("https://github.com/ayomidelog/enclave")));
        assert!(!org.matches_normalized(&request("https://github.com/other/repo")));

        let tarball =
            UrlPattern::parse("https://github.com/ayomidelog/enclave/releases/download/*/*.tar.gz")
                .unwrap();
        assert!(tarball.matches_normalized(&request(
            "https://github.com/ayomidelog/enclave/releases/download/v1/x.tar.gz"
        )));
        assert!(!tarball.matches_normalized(&request(
            "https://github.com/ayomidelog/enclave/releases/download/v1/x.zip"
        )));

        let both = UrlPattern::parse("*://cdn.example.com/assets/**").unwrap();
        assert!(both.matches_normalized(&request("http://cdn.example.com/assets/a")));
        assert!(both.matches_normalized(&request("https://cdn.example.com/assets/a")));
        assert!(!both.matches_normalized(&request("https://cdn.example.com/other")));
    }

    #[test]
    fn ip_hosts_reject_with_ip_error_not_wildcard_error() {
        assert!(matches!(
            UrlPattern::parse("https://10.0.0.1/admin"),
            Err(UrlError::IpHost(_))
        ));
        assert!(matches!(
            UrlPattern::parse("https://[::1]/admin"),
            Err(UrlError::IpHost(_))
        ));
    }

    #[test]
    fn multibyte_paths_survive_escape_decoding() {
        let pattern = UrlPattern::parse("https://example.com/münchen/**").unwrap();
        assert!(pattern.matches_normalized(&request("https://example.com/münchen/a")));
        assert!(matches!(
            UrlPattern::parse("https://example.com/%é"),
            Err(UrlError::MalformedEscape(_))
        ));
    }

    #[test]
    fn normalization_matches_appendix_c() {
        let pattern = UrlPattern::parse("https://EXAMPLE.com//a/../b").unwrap();
        assert!(pattern.matches_normalized(&request("https://example.com/b")));
        let root = UrlPattern::parse("https://example.com/**").unwrap();
        assert!(root.matches_normalized(&request("https://EXAMPLE.COM//x")));
    }

    #[test]
    fn encoded_slash_does_not_cross_segments() {
        let single = UrlPattern::parse("https://example.com/a/*/c").unwrap();
        assert!(!single.matches_normalized(&request("https://example.com/a/b%2fc/c")));
        assert!(single.matches_normalized(&request("https://example.com/a/b/c")));
        let deep = UrlPattern::parse("https://example.com/**").unwrap();
        assert!(deep.matches_normalized(&request("https://example.com/a/b%2fc/c")));
    }

    #[test]
    fn query_conditions() {
        let pattern = UrlPattern::parse("https://api.example.com/v1?a=1&b=*").unwrap();
        assert!(pattern.matches_normalized(&request("https://api.example.com/v1?a=1&b=x&c=9")));
        assert!(!pattern.matches_normalized(&request("https://api.example.com/v1?a=2&b=x")));
        assert!(!pattern.matches_normalized(&request("https://api.example.com/v1?a=1")));
        let bare = UrlPattern::parse("https://api.example.com/v1?").unwrap();
        assert!(bare.matches_normalized(&request("https://api.example.com/v1")));
        assert!(!bare.matches_normalized(&request("https://api.example.com/v1?a=1")));
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        assert!(UrlPattern::parse("").is_err());
        assert!(UrlPattern::parse("https://host/#frag").is_err());
        assert!(UrlPattern::parse("https://user@host/").is_err());
        assert!(UrlPattern::parse("ftp://host/").is_err());
        assert!(UrlPattern::parse("https://host").is_err());
        assert!(UrlPattern::parse("https://[::1]/").is_err());
        assert!(UrlPattern::parse("https://192.0.2.1/").is_err());
        assert!(UrlPattern::parse("https://host:99999/").is_err());
        assert!(UrlPattern::parse("https://host/a%zz").is_err());
    }

    #[test]
    fn ip_requests_parse_but_never_match_domain_hosts() {
        let pattern = UrlPattern::parse("https://example.com/**").unwrap();
        assert!(!pattern.matches_normalized(&request("https://192.0.2.1/x")));
        assert!(!pattern.matches_normalized(&request("https://[2001:db8::1]/x")));
        let with_port = request("https://[2001:db8::1]:8443/x");
        assert_eq!(with_port.port, 8443);
        assert!(!pattern.matches_normalized(&with_port));
    }

    #[test]
    fn query_encoding_is_symmetric() {
        let pattern = UrlPattern::parse("https://api.example.com/v1?q=%C3%BC").unwrap();
        assert!(pattern.matches_normalized(&request("https://api.example.com/v1?q=%C3%BC")));
        assert!(pattern.matches_normalized(&request("https://api.example.com/v1?q=%c3%bc")));
    }
}
