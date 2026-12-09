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
