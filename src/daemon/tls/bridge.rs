use super::*;

pub(crate) fn drain_plaintext(conn: &mut ServerConnection, output: &mut Vec<u8>) -> Result<()> {
    if output.len() >= RELAY_BUFFER_LIMIT {
        return Ok(());
    }
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                output.extend_from_slice(&buffer[..read]);
                if output.len() >= RELAY_BUFFER_LIMIT {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to read TLS plaintext"),
        }
    }
    Ok(())
}

pub(crate) fn write_plaintext(conn: &mut ServerConnection, input: &mut Vec<u8>) -> Result<()> {
    let mut written = 0;
    while written < input.len() {
        match conn.writer().write(&input[written..]) {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to buffer TLS plaintext"),
        }
    }
    input.drain(..written);
    Ok(())
}

pub(crate) fn flush_tls(conn: &mut ServerConnection, socket: &mut TcpStream) -> Result<()> {
    while conn.wants_write() {
        match conn.write_tls(socket) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to write TLS records"),
        }
    }
    Ok(())
}

pub(crate) fn write_socket(socket: &mut UnixStream, input: &mut Vec<u8>) -> Result<()> {
    let mut written = 0;
    while written < input.len() {
        match socket.write(&input[written..]) {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                input.clear();
                break;
            }
            Err(error) => return Err(error).context("failed to write the TLS bridge"),
        }
    }
    input.drain(..written);
    Ok(())
}

pub(crate) fn read_head(reader: &mut impl Read) -> Result<Option<Vec<u8>>> {
    // Absolute deadline across the whole head: the per-read socket
    // timeout alone let a byte-trickling peer hold the handshake slot.
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let Some(first) = read_line(reader, MAX_HEADER_BYTES, deadline)? else {
        return Ok(None);
    };
    if !looks_like_http(&first) {
        bail!("the TLS transport accepts HTTP requests");
    }
    let mut head = first;
    loop {
        let Some(line) = read_line(reader, MAX_HEADER_BYTES, deadline)? else {
            bail!("request ended inside the HTTP headers");
        };
        head.extend_from_slice(&line);
        if head.len() > MAX_HEADER_BYTES {
            bail!("request headers are too large");
        }
        if line == b"\r\n" || line == b"\n" {
            return Ok(Some(head));
        }
    }
}

fn read_line(reader: &mut impl Read, max: usize, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request head deadline exceeded",
            ));
        }
        match reader.read(&mut byte)? {
            0 if line.is_empty() => return Ok(None),
            0 => return Ok(Some(line)),
            _ => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(Some(line));
                }
                if line.len() > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request line is too large",
                    ));
                }
            }
        }
    }
}

fn looks_like_http(line: &[u8]) -> bool {
    line.starts_with(b"GET ")
        || line.starts_with(b"POST ")
        || line.starts_with(b"PUT ")
        || line.starts_with(b"DELETE ")
        || line.starts_with(b"HEAD ")
}
