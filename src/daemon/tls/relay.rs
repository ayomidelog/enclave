use super::*;

pub(crate) fn write_http_error(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<()> {
    let reason = match status {
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Bad Request",
    };
    let body = serde_json::json!({
        "schema_version": 1,
        "ok": false,
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "error": { "code": code, "message": message, "retryable": false },
    })
    .to_string();
    write!(
        tls,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    tls.flush()?;
    Ok(())
}

pub(crate) fn relay(
    mut tls: StreamOwned<ServerConnection, TcpStream>,
    mut unix: UnixStream,
) -> Result<()> {
    tls.sock
        .set_nonblocking(true)
        .context("failed to make the TLS socket nonblocking")?;
    unix.set_nonblocking(true)
        .context("failed to make the TLS bridge nonblocking")?;

    let mut to_unix = Vec::new();
    let mut to_tls = Vec::new();
    let mut tls_eof = false;
    let mut unix_eof = false;
    let mut unix_write_closed = false;
    let mut tls_close_sent = false;
    let mut close_deadline = None;
    let mut read_buffer = vec![0_u8; 64 * 1024];

    loop {
        drain_plaintext(&mut tls.conn, &mut to_unix)?;
        if tls_close_sent {
            to_unix.clear();
        } else {
            write_socket(&mut unix, &mut to_unix)?;
        }
        write_plaintext(&mut tls.conn, &mut to_tls)?;
        flush_tls(&mut tls.conn, &mut tls.sock)?;

        if tls_eof && to_unix.is_empty() && !unix_write_closed {
            let _ = unix.shutdown(std::net::Shutdown::Write);
            unix_write_closed = true;
        }
        if unix_eof && to_tls.is_empty() && !tls_close_sent && !tls_eof {
            tls.conn.send_close_notify();
            // Bounded flush: blocking mode with the 300s request timeout
            // still armed would pin this relay thread/slot for minutes on
            // one stalled peer. A short write timeout fails the flush
            // instead; the close proceeds regardless.
            tls.sock.set_nonblocking(false).ok();
            let _ = tls
                .sock
                .set_write_timeout(Some(std::time::Duration::from_secs(5)));
            while tls.conn.wants_write() {
                match tls.conn.write_tls(&mut tls.sock) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) => {
                        tracing::debug!("TLS close-notify flush failed: {error}");
                        break;
                    }
                }
            }
            let _ = tls.sock.set_write_timeout(Some(REQUEST_TIMEOUT));
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            tls.sock.set_nonblocking(true).ok();
            tls_close_sent = true;
            close_deadline = Some(Instant::now() + RELAY_CLOSE_LINGER);
        }
        if tls_eof && unix_eof && to_unix.is_empty() {
            break;
        }
        if close_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }

        let mut tcp_events = 0;
        if !tls_eof && to_unix.len() < RELAY_BUFFER_LIMIT {
            tcp_events |= libc::POLLIN;
        }
        if tls.conn.wants_write() {
            tcp_events |= libc::POLLOUT;
        }
        let mut unix_events = 0;
        if !unix_eof && to_tls.len() < RELAY_BUFFER_LIMIT {
            unix_events |= libc::POLLIN;
        }
        if !to_unix.is_empty() {
            unix_events |= libc::POLLOUT;
        }
        if tcp_events == 0 && unix_events == 0 {
            break;
        }
        let mut descriptors = [
            libc::pollfd {
                fd: tls.sock.as_raw_fd(),
                events: tcp_events,
                revents: 0,
            },
            libc::pollfd {
                fd: unix.as_raw_fd(),
                events: unix_events,
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, RELAY_POLL_MS) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("TLS relay poll failed");
        }
        if result == 0 {
            continue;
        }
        if descriptors[1].revents & libc::POLLIN != 0 {
            match unix.read(&mut read_buffer) {
                Ok(0) => unix_eof = true,
                Ok(read) => to_tls.extend_from_slice(&read_buffer[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error).context("failed to read the TLS bridge"),
            }
        } else if descriptors[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            unix_eof = true;
        }
        if descriptors[1].revents & libc::POLLOUT != 0 {
            write_socket(&mut unix, &mut to_unix)?;
        }

        if !tls_eof && descriptors[0].revents & libc::POLLIN != 0 {
            match tls.conn.read_tls(&mut tls.sock) {
                Ok(0) => tls_eof = true,
                Ok(_) => {
                    if let Err(error) = tls.conn.process_new_packets() {
                        return Err(error).context("TLS relay could not process records");
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error).context("failed to read TLS records"),
            }
        } else if descriptors[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            tls_eof = true;
        }
        if descriptors[0].revents & libc::POLLOUT != 0 || tls.conn.wants_write() {
            flush_tls(&mut tls.conn, &mut tls.sock)?;
        }
    }
    let _ = unix.shutdown(std::net::Shutdown::Both);
    Ok(())
}
