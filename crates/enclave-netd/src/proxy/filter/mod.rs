//! HTTP filtering and T4 relay: pump, streams, opaque relay,
//! URL filtering, and decision records.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{decide, Reason, RequestCtx, Tier, Verdict};
use enclave_netpolicy::name::NormalizedName;
use enclave_netpolicy::peek::{self};
use enclave_netpolicy::policy::{Layer, Mode};
use enclave_netpolicy::rule::Protocol;
use enclave_netpolicy::url::{HostRef, RequestScheme, RequestUrl};

use super::super::enforce::WorkspacePolicy;
use super::super::record::{DecisionRecord, RecordVerdict};

use super::outcome::{render_http403, set_linger_zero};
use super::transparent::CONNECT_TIMEOUT;
use super::types::{DenyHow, ExchangeEnd, FlowGuard, ProxyMode, Shared};

/// Max requests filtered on one connection. Past it the connection
/// closes (clients reconnect transparently); without a bound, one
/// keep-alive client could spam records forever.
mod http;
mod pump;
mod record;
mod relay;
mod stream;

pub(crate) use pump::FilterPump;
pub(crate) use relay::{relay_opaque, splice};
pub(crate) use stream::FilterStream;

pub(crate) const MAX_FILTERED_REQUESTS: u64 = 1024;

/// Max bytes in one chunk-size line (extensions included).
pub(crate) const MAX_CHUNK_LINE: usize = 16 * 1024;
