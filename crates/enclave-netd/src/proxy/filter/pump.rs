use super::*;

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
    ) -> Option<Self> {
        // A failed timeout arm means reads can block indefinitely past
        // the configured idle timeout, holding threads and proxy slots:
        // refuse the pump instead of proceeding unarmed.
        if let Err(error) = client.set_read_timeout(Some(idle)) {
            eprintln!("netd: cannot arm client read timeout: {error}");
            return None;
        }
        if let Err(error) = upstream.set_read_timeout(Some(idle)) {
            eprintln!("netd: cannot arm upstream read timeout: {error}");
            return None;
        }
        Some(Self {
            client,
            upstream,
            cbuf: prefix,
            ubuf: Vec::new(),
            idle,
        })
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
                            // Kind matters: the filter loop treats
                            // UnexpectedEof (disconnect mid-head) quietly,
                            // unlike malformed heads which deny.
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "truncated head",
                            ))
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
