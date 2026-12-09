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

mod core;
mod head;
mod http;
mod types;

pub use core::{peek, PeekResult};
pub use head::{parse_request_head, parse_response_head};
pub use types::{
    ClientHello, HttpHead, HttpRequestLine, HttpResponseHead, PeekInvalid, Peeked,
    MAX_HTTP_HEADERS, MAX_TLS_RECORD,
};
