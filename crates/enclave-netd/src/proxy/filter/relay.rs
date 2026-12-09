use super::*;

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
                Ok(0) => {
                    client_open = false;
                    // Half-close: upstream sees EOF after buffered bytes,
                    // but its reply still reaches the client. Both would
                    // discard that reply.
                    let _ = upstream.shutdown_write();
                }
                Err(_) => {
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
                Ok(0) => {
                    upstream_open = false;
                    let _ = client.shutdown_write();
                }
                Err(_) => {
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
    let feeder = match feeder {
        Ok(thread) => thread,
        Err(error) => {
            // Without the feeder, client-to-upstream bytes black-hole
            // until idle timeout: abort the splice instead.
            eprintln!("netd: splice feeder spawn failed: {error}; closing splice");
            return;
        }
    };
    let mut upstream_reader = upstream;
    let mut client_writer = client;
    copy_until_end(&mut upstream_reader, &mut client_writer, shutdown, idle);
    // Shutting down only the write side does not wake the feeder blocked
    // reading the client clone, so the join below would linger to the
    // idle timeout. Downstream already ended; close both directions on
    // this socket to wake the feeder's read at once.
    let _ = client_writer.shutdown(std::net::Shutdown::Both);
    let _ = feeder.join();
}

fn copy_until_end(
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
