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
/// A filtered leg: plaintext TCP or a terminated TLS session. The
/// pump frames reads, writes verbatim, and closes; nothing in it
/// knows which transport it holds.
pub(crate) trait FilterStream: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn shutdown_both(&self) -> std::io::Result<()>;
    /// Abortive close (RST): TCP sets linger-zero; TLS legs can only
    /// shut down (no RST inside a session).
    fn shutdown_reset(&self);
    fn raw_fd(&self) -> std::os::unix::io::RawFd;
}

impl FilterStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        set_linger_zero(self);
        let _ = self.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.as_raw_fd()
    }
}

/// Max requests filtered on one connection. Past it the connection
/// closes (clients reconnect transparently); without a bound, one
/// keep-alive client could spam records forever.
pub(crate) const MAX_FILTERED_REQUESTS: u64 = 1024;

/// Max bytes in one chunk-size line (extensions included).
pub(crate) const MAX_CHUNK_LINE: usize = 16 * 1024;

/// The T4 byte pump: framed request/response relay between a client
/// and one upstream connection. Heads forward verbatim; bodies stream
/// without buffering past one chunk.
pub(crate) struct FilterPump {
    pub(crate) client: Box<dyn FilterStream>,
    pub(crate) upstream: Box<dyn FilterStream>,
    pub(crate) cbuf: Vec<u8>,
    pub(crate) ubuf: Vec<u8>,
    pub(crate) idle: Duration,
}

impl FilterPump {
    pub(crate) fn new(
        client: Box<dyn FilterStream>,
        upstream: Box<dyn FilterStream>,
        prefix: Vec<u8>,
        idle: Duration,
    ) -> Self {
        let _ = client.set_read_timeout(Some(idle));
        let _ = upstream.set_read_timeout(Some(idle));
        Self {
            client,
            upstream,
            cbuf: prefix,
            ubuf: Vec::new(),
            idle,
        }
    }

    /// Answer on the client leg (denials) and close it. TLS legs
    /// encrypt through the session; duplicating the stream would
    /// corrupt it, so answering owns the pump's handle.
    pub(crate) fn answer(&mut self, bytes: &[u8]) {
        let _ = self.client.write_all(bytes);
        let _ = self.client.flush();
        let _ = self.client.shutdown_both();
    }

    /// Abort the client leg without answering (Reset policy).
    pub(crate) fn reset(&mut self) {
        self.client.shutdown_reset();
    }

    /// Hand the connection to the opaque relay (101 upgrade): flush
    /// buffered bytes first so nothing captured is lost, then copy
    /// both directions until both sides close or idle out.
    pub(crate) fn into_opaque(self, shutdown: &Arc<AtomicBool>) {
        let Self {
            mut client,
            mut upstream,
            cbuf,
            ubuf,
            idle,
        } = self;
        if !ubuf.is_empty() && client.write_all(&ubuf).is_err() {
            return;
        }
        if !cbuf.is_empty() && upstream.write_all(&cbuf).is_err() {
            return;
        }
        relay_opaque(&mut *client, &mut *upstream, shutdown, idle);
    }

    /// Read the next request head from the client. `Ok(None)` is a
    /// clean EOF with nothing buffered; anything truncated or
    /// malformed is an error.
    pub(crate) fn next_request(&mut self) -> std::io::Result<Option<(peek::HttpHead, Vec<u8>)>> {
        loop {
            match peek::parse_request_head(&self.cbuf) {
                Ok(Some((head, used))) => {
                    let bytes: Vec<u8> = self.cbuf.drain(..used).collect();
                    return Ok(Some((head, bytes)));
                }
                Ok(None) => {
                    if !self.fill_client()? {
                        return if self.cbuf.is_empty() {
                            Ok(None)
                        } else {
                            Err(std::io::Error::other("truncated head"))
                        };
                    }
                }
                Err(error) => return Err(std::io::Error::other(error.to_string())),
            }
        }
    }

    pub(crate) fn fill_client(&mut self) -> std::io::Result<bool> {
        if self.cbuf.len() > peek::MAX_HTTP_HEADERS {
            return Err(std::io::Error::other("head too long"));
        }
        let mut chunk = vec![0u8; 4096];
        match self.client.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.cbuf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn fill_upstream(&mut self) -> std::io::Result<bool> {
        if self.ubuf.len() > peek::MAX_HTTP_HEADERS {
            return Err(std::io::Error::other("head too long"));
        }
        let mut chunk = vec![0u8; 4096];
        match self.upstream.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.ubuf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    /// Relay one allowed exchange: request head (already judged) plus
    /// body, then the response head plus body. Returns how the
    /// connection continues.
    pub(crate) fn relay_exchange(
        &mut self,
        head: &peek::HttpHead,
        head_bytes: &[u8],
    ) -> std::io::Result<ExchangeEnd> {
        self.upstream.write_all(head_bytes)?;
        self.relay_request_body(head)?;
        // Interim 1xx heads relay verbatim until the final status;
        // 101 is final (the switch), not interim.
        let response = loop {
            let (response, used) = self.next_response()?;
            let bytes: Vec<u8> = self.ubuf.drain(..used).collect();
            self.client.write_all(&bytes)?;
            if response.status == 101 || response.status >= 200 {
                break response;
            }
        };
        if response.status == 101 {
            // Switched protocols: the rest is opaque frames, not HTTP.
            return Ok(ExchangeEnd::Splice);
        }
        let must_close = self.relay_response_body(&head.method, &response)?;
        if must_close || head.connection_close || response.connection_close {
            return Ok(ExchangeEnd::Close);
        }
        Ok(ExchangeEnd::Again)
    }

    pub(crate) fn next_response(&mut self) -> std::io::Result<(peek::HttpResponseHead, usize)> {
        loop {
            match peek::parse_response_head(&self.ubuf) {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {
                    if !self.fill_upstream()? {
                        return Err(std::io::Error::other("truncated head"));
                    }
                }
                Err(error) => return Err(std::io::Error::other(error.to_string())),
            }
        }
    }

    /// Relay exactly `n` bytes from `reader` (+ its buffer) to `writer`.
    pub(crate) fn relay_sized(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
        mut n: u64,
    ) -> std::io::Result<()> {
        while n > 0 {
            if buffer.is_empty() {
                let mut chunk = vec![0u8; 64 * 1024];
                match reader.read(&mut chunk) {
                    Ok(0) => return Err(std::io::Error::other("truncated body")),
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    Err(error) => return Err(error),
                }
            }
            let take = n.min(buffer.len() as u64) as usize;
            writer.write_all(&buffer.drain(..take).collect::<Vec<u8>>())?;
            n -= take as u64;
        }
        Ok(())
    }

    /// Relay a chunked body verbatim through the terminating chunk and
    /// its trailers. Chunk lines cap at [`MAX_CHUNK_LINE`]; data
    /// streams unbounded (the idle timeout bounds stalls, exactly
    /// like the opaque splice).
    pub(crate) fn relay_chunked(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
    ) -> std::io::Result<()> {
        loop {
            let line = Self::chunk_line(&mut *reader, buffer, &mut *writer)?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| std::io::Error::other("bad chunk size"))?;
            if size == 0 {
                // Trailers to the terminating empty line, then done.
                loop {
                    let trailer = Self::chunk_line(&mut *reader, buffer, &mut *writer)?;
                    if trailer.is_empty() {
                        return Ok(());
                    }
                }
            }
            Self::relay_sized(&mut *reader, buffer, &mut *writer, size)?;
            // Each chunk's data ends in CRLF.
            let mut crlf = [0u8; 2];
            Self::read_exact_line(&mut *reader, buffer, &mut crlf)?;
            if crlf != [b'\r', b'\n'] {
                return Err(std::io::Error::other("bad chunk end"));
            }
            writer.write_all(&crlf)?;
        }
    }

    /// Read one CRLF-terminated line, forward it verbatim, and return
    /// it without the terminator.
    pub(crate) fn chunk_line(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
    ) -> std::io::Result<String> {
        loop {
            if let Some(pos) = buffer.windows(2).position(|window| window == b"\r\n") {
                let line: Vec<u8> = buffer.drain(..pos + 2).collect();
                writer.write_all(&line)?;
                let text = String::from_utf8(line[..pos].to_vec())
                    .map_err(|_| std::io::Error::other("bad chunk line"))?;
                return Ok(text);
            }
            if buffer.len() > MAX_CHUNK_LINE {
                return Err(std::io::Error::other("chunk line too long"));
            }
            let mut chunk = vec![0u8; 4096];
            match reader.read(&mut chunk) {
                Ok(0) => return Err(std::io::Error::other("truncated chunks")),
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn read_exact_line(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        out: &mut [u8],
    ) -> std::io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if buffer.is_empty() {
                let mut chunk = vec![0u8; 4096];
                match reader.read(&mut chunk) {
                    Ok(0) => return Err(std::io::Error::other("truncated chunks")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(error) => return Err(error),
                }
            }
            let take = (out.len() - filled).min(buffer.len());
            out[filled..filled + take].copy_from_slice(&buffer.drain(..take).collect::<Vec<u8>>());
            filled += take;
        }
        Ok(())
    }

    pub(crate) fn relay_request_body(&mut self, head: &peek::HttpHead) -> std::io::Result<()> {
        if let Some(length) = head.content_length {
            let (reader, buffer, writer) = (&mut self.client, &mut self.cbuf, &mut self.upstream);
            return Self::relay_sized(&mut **reader, buffer, &mut **writer, length);
        }
        if head.chunked {
            let (reader, buffer, writer) = (&mut self.client, &mut self.cbuf, &mut self.upstream);
            return Self::relay_chunked(&mut **reader, buffer, &mut **writer);
        }
        Ok(())
    }

    /// Relay the response body; returns whether the exchange must
    /// close afterwards (unframed bodies run to EOF).
    pub(crate) fn relay_response_body(
        &mut self,
        method: &str,
        response: &peek::HttpResponseHead,
    ) -> std::io::Result<bool> {
        // 1xx, 204, and 304 never carry bodies, whatever the headers
        // claim; HEAD responses describe a body they never send.
        if method.eq_ignore_ascii_case("head") || matches!(response.status, 100..=199 | 204 | 304) {
            return Ok(false);
        }
        if response.chunked {
            let (reader, buffer, writer) = (&mut self.upstream, &mut self.ubuf, &mut self.client);
            Self::relay_chunked(&mut **reader, buffer, &mut **writer)?;
            return Ok(false);
        }
        if let Some(length) = response.content_length {
            let (reader, buffer, writer) = (&mut self.upstream, &mut self.ubuf, &mut self.client);
            Self::relay_sized(&mut **reader, buffer, &mut **writer, length)?;
            return Ok(false);
        }
        // No framing: the body runs to EOF, so this exchange ends the
        // connection however the tokens read. Drain to close.
        loop {
            let mut chunk = vec![0u8; 64 * 1024];
            if !self.ubuf.is_empty() {
                let bytes: Vec<u8> = self.ubuf.drain(..).collect();
                self.client.write_all(&bytes)?;
                continue;
            }
            match self.upstream.read(&mut chunk) {
                Ok(0) => return Ok(true),
                Ok(n) => self.client.write_all(&chunk[..n])?,
                Err(error) => return Err(error),
            }
        }
    }
}

/// Bidirectional opaque relay after a 101 switch: poll both legs,
/// forwarding ready bytes each way, with half-close propagation (one
/// side's EOF shuts the other's write side; the relay ends when both
/// close, error, or idle out). Single-threaded so TLS legs never need
/// shared session state; transport-agnostic so TCP and TLS share it.
/// Legs stay blocking (reads carry the idle timeout): poll only picks
/// the ready direction, so rustls writes never see WouldBlock.
pub(crate) fn relay_opaque(
    client: &mut dyn FilterStream,
    upstream: &mut dyn FilterStream,
    shutdown: &Arc<AtomicBool>,
    idle: Duration,
) {
    let mut client_open = true;
    let mut upstream_open = true;
    let mut last_activity = Instant::now();
    let mut chunk = vec![0u8; 64 * 1024];
    while (client_open || upstream_open) && !shutdown.load(Ordering::Relaxed) {
        if last_activity.elapsed() > idle {
            return;
        }
        let mut fds = [
            libc::pollfd {
                fd: client.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: upstream.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid fds, borrowed for the call only.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) };
        if ready < 0 {
            return;
        }
        if ready == 0 {
            continue;
        }
        // Client to upstream.
        if client_open && fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match client.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    client_open = false;
                    let _ = upstream.shutdown_both();
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    if upstream.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                }
            }
        }
        // Upstream to client.
        if upstream_open && fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match upstream.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    upstream_open = false;
                    let _ = client.shutdown_both();
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    if client.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

/// Bidirectional copy until either side ends, idles out, or shuts
/// down. The peeked prefix flushes upstream first: it is already off
/// the client socket, and dropping it would corrupt the stream.
pub(crate) fn splice(
    client: TcpStream,
    mut upstream: TcpStream,
    shutdown: &Arc<AtomicBool>,
    prefix: &[u8],
    idle: Duration,
) {
    if !prefix.is_empty() && upstream.write_all(prefix).is_err() {
        return;
    }
    let shutdown_up = Arc::clone(shutdown);
    let mut client_reader = match client.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let mut upstream_writer = match upstream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let feeder = std::thread::Builder::new()
        .name("netd-splice-up".to_string())
        .spawn(move || {
            copy_until_end(&mut client_reader, &mut upstream_writer, &shutdown_up, idle);
            // Write-only: the client half-closed (busybox `nc` does on
            // stdin EOF), but the reply still comes back on this side;
            // `Both` would discard it.
            let _ = upstream_writer.shutdown(std::net::Shutdown::Write);
        });
    let mut upstream_reader = upstream;
    let mut client_writer = client;
    copy_until_end(&mut upstream_reader, &mut client_writer, shutdown, idle);
    let _ = client_writer.shutdown(std::net::Shutdown::Write);
    if let Ok(thread) = feeder {
        let _ = thread.join();
    }
}

pub(crate) fn copy_until_end(
    reader: &mut dyn FilterStream,
    writer: &mut dyn FilterStream,
    shutdown: &Arc<AtomicBool>,
    idle: Duration,
) {
    reader.set_read_timeout(Some(idle)).ok();
    let mut buffer = vec![0u8; 16384];
    while !shutdown.load(Ordering::Relaxed) {
        match reader.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => {
                if writer.write_all(&buffer[..n]).is_err() {
                    return;
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::TimedOut
                    || error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return;
            }
            Err(_) => return,
        }
    }
}

impl Shared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
    ) -> DecisionRecord {
        DecisionRecord {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: if policy.workspace_name.is_empty() {
                None
            } else {
                Some(policy.workspace_name.clone())
            },
            tier: Tier::T3,
            verdict,
            mode: policy.compiled.policy.mode,
            reason,
            rule_id,
            layer,
            list: None,
            protocol: Some(Protocol::Tcp),
            dst_ip: original.map(|addr| addr.ip()),
            dst_port: original.map(|addr| addr.port()),
            name,
            qtype: None,
            answers: Vec::new(),
            client_ip: Some(client),
            upstream_ms: None,
            url: None,
            method,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: Some(policy.generation),
            operation_id: None,
        }
    }

    /// One T3-admitted plaintext connection at Url enforcement: filter
    /// every request head by URL and method (T4), relaying allowed
    /// exchanges framed so keep-alive pairs correctly. Each request is
    /// judged on its own Host — a keep-alive host-switch cannot smuggle
    /// past the first request's verdict. Denials answer 403 and close;
    /// soft modes forward with `would_deny` records instead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn filter_http(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        let upstream = match self.fd.dial(workspace, original, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("netd: filter dial to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
                return;
            }
        };
        self.observe_handshake(workspace, ProxyMode::Intercept, dial_started.elapsed());
        let idle = policy.compiled.policy.tls.resolve_idle_timeout();
        let _flow = FlowGuard::register(
            &self.flows,
            &self.flow_ids,
            workspace,
            ProxyMode::Intercept,
            &client,
            &upstream,
        );
        let pump = FilterPump::new(Box::new(client), Box::new(upstream), prefix, idle);
        self.filter_loop(pump, policy, peer, original, RequestScheme::Http);
    }

    /// The per-request judge shared by plaintext and intercepted legs:
    /// build each request's URL, decide at T4, relay or deny. The only
    /// leg difference is the URL scheme (what the transport proved).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn filter_loop(
        &self,
        mut pump: FilterPump,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        original: SocketAddr,
        scheme: RequestScheme,
    ) {
        for _ in 0..MAX_FILTERED_REQUESTS {
            match pump.next_request() {
                Ok(None) => return,
                Err(error) => {
                    eprintln!("netd: filter read for {peer} failed: {error}");
                    self.emit(self.record(
                        policy,
                        RecordVerdict::Deny,
                        Reason::UnknownProtocol,
                        None,
                        None,
                        None,
                        None,
                        Some(original),
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                }
                Ok(Some((head, head_bytes))) => {
                    if head.method.eq_ignore_ascii_case("connect") {
                        // CONNECT names no URL and transparent mode has
                        // nothing to tunnel to: never splice. Plaintext
                        // legs get a final 502 like explicit CONNECT
                        // failures; TLS legs cannot carry plaintext, so
                        // they close.
                        self.emit(self.record(
                            policy,
                            RecordVerdict::Deny,
                            Reason::UnknownProtocol,
                            None,
                            None,
                            None,
                            Some(head.method),
                            Some(original),
                            peer.ip(),
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        if scheme == RequestScheme::Http {
                            let body = "cannot tunnel CONNECT on transparent paths\n";
                            let _ = write!(
                                pump.client,
                                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = pump.client.shutdown_both();
                        }
                        return;
                    }
                    let Some((name, url, url_logged)) =
                        self.filter_url(&mut pump, policy, &head, &original, peer, scheme)
                    else {
                        return;
                    };
                    // URL-scoped T4: when URL rules cover the request
                    // host, the request judges against the URL
                    // projection, not the full policy, so a
                    // connection-level CIDR, domain, or list leg cannot
                    // grant a path its URL rules do not cover.
                    // Uncovered hosts and hostless requests keep the
                    // full policy (judged by destination IP).
                    let scope = match (&policy.url_scoped, &name) {
                        (Some(scoped), Some(name))
                            if scoped.layers.values().any(|layer| {
                                layer.rules.iter().any(|rule| {
                                    rule.urls.iter().any(|pattern| pattern.host.matches(name))
                                })
                            }) =>
                        {
                            scoped
                        }
                        _ => &policy.compiled.policy,
                    };
                    let decision = decide(
                        scope,
                        &RequestCtx {
                            tier: Tier::T4,
                            protocol: Some(Protocol::Tcp),
                            dst_ip: Some(original.ip()),
                            dst_port: Some(original.port()),
                            name: name.clone(),
                            url: Some(url),
                            method: Some(head.method.to_ascii_uppercase()),
                            host_local_allowed: policy.host_local_allowed,
                        },
                        &*self.snapshots,
                    );
                    let soft = policy.compiled.policy.mode != Mode::Enforce;
                    if decision.verdict == Verdict::Deny && !soft {
                        self.emit(self.record_t4(
                            policy,
                            RecordVerdict::Deny,
                            decision.reason,
                            Some(decision.terminal.rule_id.clone()),
                            decision.terminal.layer,
                            name.as_ref().map(|name| name.as_str().to_string()),
                            Some(head.method.clone()),
                            Some(original),
                            peer.ip(),
                            url_logged,
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        self.bump(|stats| stats.http_denied += 1);
                        match DenyHow::for_http(
                            &policy.compiled.policy,
                            &head.method,
                            head.host.as_deref().unwrap_or_default(),
                            &head.target,
                        ) {
                            DenyHow::Http403 { request } => {
                                let page = render_http403(
                                    &policy.compiled.policy,
                                    Some(&decision.terminal.rule_id),
                                    decision.terminal.layer,
                                    &policy.workspace_name,
                                    &request,
                                );
                                pump.answer(&page);
                            }
                            DenyHow::Reset => {
                                pump.reset();
                            }
                            _ => {
                                pump.answer(&[]);
                            }
                        }
                        return;
                    }
                    // Hard denies returned above, so a deny here is a
                    // soft-mode `would_deny` with the bytes forwarded.
                    let recorded = if decision.verdict == Verdict::Deny {
                        RecordVerdict::WouldDeny
                    } else {
                        RecordVerdict::Allow
                    };
                    self.emit(self.record_t4(
                        policy,
                        recorded,
                        decision.reason,
                        Some(decision.terminal.rule_id.clone()),
                        decision.terminal.layer,
                        name.as_ref().map(|name| name.as_str().to_string()),
                        Some(head.method.clone()),
                        Some(original),
                        peer.ip(),
                        url_logged,
                    ));
                    self.bump(|stats| stats.http_requests += 1);
                    match pump.relay_exchange(&head, &head_bytes) {
                        Ok(ExchangeEnd::Again) => {}
                        Ok(ExchangeEnd::Close) => return,
                        Ok(ExchangeEnd::Splice) => {
                            pump.into_opaque(&self.shutdown);
                            return;
                        }
                        Err(_) => return,
                    }
                }
            }
        }
    }

    /// Build the decision URL for one filtered request: absolute-form
    /// targets parse directly (and must agree with Host when both are
    /// present); origin-form needs the Host header, else the URL names
    /// the destination IP literally. The scheme is the leg's (what the
    /// transport proved); a crossed absolute-form claims a transport
    /// that did not happen. Returns the decision name (None for IP
    /// URLs), the URL, and the query-stripped URL for records.
    /// Malformed or smuggling-shaped requests answer 400 and None.
    pub(crate) fn filter_url(
        &self,
        pump: &mut FilterPump,
        policy: &Arc<WorkspacePolicy>,
        head: &peek::HttpHead,
        original: &SocketAddr,
        peer: SocketAddr,
        scheme: RequestScheme,
    ) -> Option<(Option<NormalizedName>, RequestUrl, Option<String>)> {
        // Malformed or smuggling-shaped requests answer 400: the
        // framing parsed, but no URL can be judged from it.
        macro_rules! bad {
            () => {{
                self.emit(self.record(
                    policy,
                    RecordVerdict::Deny,
                    Reason::UnknownProtocol,
                    None,
                    None,
                    None,
                    Some(head.method.clone()),
                    Some(*original),
                    peer.ip(),
                ));
                self.bump(|stats| stats.proxy_denied += 1);
                pump.answer(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return None;
            }};
        }
        let scheme_text = match scheme {
            RequestScheme::Http => "http",
            RequestScheme::Https => "https",
        };
        let url = if head.target.contains("://") {
            let Ok(parsed) = RequestUrl::parse(&head.target) else {
                bad!();
            };
            if parsed.scheme != scheme {
                bad!();
            }
            if let Some(host) = head.host.as_deref() {
                let bare = host
                    .strip_prefix('[')
                    .and_then(|rest| rest.split(']').next())
                    .unwrap_or_else(|| host.rsplit(':').next().unwrap_or(host));
                let matches = match &parsed.host {
                    HostRef::Name(name) => bare.eq_ignore_ascii_case(name.as_str()),
                    HostRef::Ip(ip) => bare.parse::<IpAddr>().is_ok_and(|held| held == *ip),
                };
                // Host/authority mismatch is smuggling: which name
                // would the decision even judge?
                if !matches {
                    bad!();
                }
            }
            parsed
        } else {
            if !head.target.starts_with('/') {
                bad!();
            }
            match head.host.as_deref() {
                Some(host) => {
                    let Ok(parsed) =
                        RequestUrl::parse(&format!("{scheme_text}://{host}{}", head.target))
                    else {
                        bad!();
                    };
                    parsed
                }
                None => {
                    // HTTP/1.0 without Host: judge the destination IP,
                    // never a name the bytes did not carry.
                    let authority = match original.ip() {
                        IpAddr::V4(ip) => ip.to_string(),
                        IpAddr::V6(ip) => format!("[{ip}]"),
                    };
                    let Ok(parsed) = RequestUrl::parse(&format!(
                        "{scheme_text}://{authority}:{}{}",
                        original.port(),
                        head.target
                    )) else {
                        bad!();
                    };
                    parsed
                }
            }
        };
        let name = match &url.host {
            HostRef::Name(name) => Some(name.clone()),
            HostRef::Ip(_) => None,
        };
        // Records carry the URL without its query string: paths decide
        // policy, queries carry user data.
        let default_port = match scheme {
            RequestScheme::Http => 80,
            RequestScheme::Https => 443,
        };
        let authority = match &url.host {
            HostRef::Name(name) => {
                if url.port == default_port {
                    name.as_str().to_string()
                } else {
                    format!("{}:{}", name.as_str(), url.port)
                }
            }
            HostRef::Ip(ip) => format!("{ip}:{}", url.port),
        };
        let logged = format!("{scheme_text}://{authority}{}", url.path_string());
        Some((name, url, Some(logged)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_t4(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
        url: Option<String>,
    ) -> DecisionRecord {
        let mut record = self.record(
            policy, verdict, reason, rule_id, layer, name, method, original, client,
        );
        record.tier = Tier::T4;
        record.url = url;
        record
    }
}
