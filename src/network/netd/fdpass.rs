use super::*;

/// Serve the privileged helper channel: `netd` cannot `setns` or mark
/// sockets, so it asks here and the daemon dials upstream sockets and
/// binds in-netns listeners on its behalf, passing the finished
/// sockets back. One thread per connection, one request per
/// connection: the handler thread joins the workspace netns itself
/// and exits after replying, so the join cannot leak anywhere.
const FD_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_FD_REQUESTS: usize = 32;

pub(crate) fn serve_fd_channel(state_dir: &Path) -> Result<()> {
    let path = FdClient::channel_path(state_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&path)
        .with_context(|| format!("failed to bind {}", path.display()))?;
    // Owner-only socket: peer credentials below pin the one legitimate
    // client (the supervised netd), but the socket file itself should not
    // even be connectable by other uids.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to secure {}", path.display()))?;
    }
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("netd-fd-channel".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        // Pin the peer to the supervised netd pid: this
                        // channel dials arbitrary destinations from workspace
                        // netns with the upstream mark (skipping T3), so any
                        // other same-uid caller would get a policy bypass.
                        let Some(expected_pid) = super::netd_pid() else {
                            tracing::debug!("fd channel refused: no supervised netd");
                            continue;
                        };
                        match peer_pid(&stream) {
                            Ok(pid) if pid == i32::try_from(expected_pid).unwrap_or(-1) => {}
                            Ok(pid) => {
                                tracing::warn!(
                                    "fd channel refused peer pid {pid} (netd is {expected_pid})"
                                );
                                continue;
                            }
                            Err(error) => {
                                tracing::warn!("fd channel peer check failed: {error:#}");
                                continue;
                            }
                        }
                        if active.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                            >= MAX_FD_REQUESTS
                        {
                            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            tracing::warn!("fd channel refused: too many concurrent requests");
                            continue;
                        }
                        let active = std::sync::Arc::clone(&active);
                        let counter = std::sync::Arc::clone(&active);
                        if let Err(error) = std::thread::Builder::new()
                            .name("netd-fd-request".to_string())
                            .spawn(move || {
                                let _slot = FdSlot(active);
                                serve_fd_request(stream);
                            })
                        {
                            // The FdSlot that decrements on drop was never
                            // created: hand the slot back explicitly or the
                            // channel leaks one of MAX_FD_REQUESTS per
                            // spawn failure until it refuses everything.
                            counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            tracing::warn!("fd channel thread spawn failed: {error:#}");
                        }
                    }
                    Err(error) => tracing::debug!("fd channel accept failed: {error:#}"),
                }
            }
        })
        .context("failed to spawn fd channel")?;
    Ok(())
}

struct FdSlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for FdSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The connecting pid from SO_PEERCRED.
fn peer_pid(stream: &std::os::unix::net::UnixStream) -> Result<i32> {
    use std::os::fd::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("SO_PEERCRED failed");
    }
    Ok(cred.pid)
}

fn serve_fd_request(stream: std::os::unix::net::UnixStream) {
    // Bounded reads/writes: a peer that connects and stalls must not hold a
    // request slot (or this thread) forever.
    let _ = stream.set_read_timeout(Some(FD_REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FD_REQUEST_TIMEOUT));
    let mut stream = stream;
    let reply = match recv_frame(&mut stream)
        .map_err(|error| error.to_string())
        .and_then(|json| {
            serde_json::from_slice::<NetdToDaemon>(&json).map_err(|error| error.to_string())
        }) {
        Ok(NetdToDaemon::DialRequest {
            id,
            workspace_ip,
            dst,
            timeout_ms,
        }) => match dial_for_workspace(workspace_ip, dst, Duration::from_millis(timeout_ms)) {
            Ok(fd) => (id, fd_pass_result(id, true, None), Some(fd)),
            Err(error) => (id, fd_pass_result(id, false, Some(error)), None),
        },
        Ok(NetdToDaemon::BindRequest { id, workspace_ip }) => {
            match bind_for_workspace(workspace_ip) {
                Ok(fd) => (id, fd_pass_result(id, true, None), Some(fd)),
                Err(error) => (id, fd_pass_result(id, false, Some(error)), None),
            }
        }
        Ok(other) => {
            let name = match &other {
                NetdToDaemon::Ready { .. } => "ready",
                NetdToDaemon::Record(_) => "record",
                NetdToDaemon::Stats(_) => "stats",
                NetdToDaemon::InsertAddrs { .. } => "insert_addrs",
                NetdToDaemon::InsertDoh { .. } => "insert_doh",
                NetdToDaemon::PolicyRejected { .. } => "policy_rejected",
                NetdToDaemon::SnapshotInstalled { .. } => "snapshot_installed",
                NetdToDaemon::StatsSnapshot { .. } => "stats_snapshot",
                NetdToDaemon::DialRequest { .. } => "dial_request",
                NetdToDaemon::BindRequest { .. } => "bind_request",
            };
            tracing::warn!("fd channel received unexpected message from netd: {name}");
            return;
        }
        Err(error) => {
            tracing::debug!("fd channel bad request: {error}");
            return;
        }
    };
    let (id, result, fd) = reply;
    let json = match serde_json::to_vec(&result) {
        Ok(json) => json,
        Err(error) => {
            tracing::debug!("fd reply {id} unserializable: {error}");
            return;
        }
    };
    if send_frame(&mut stream, &json).is_err() {
        return;
    }
    if let Some(fd) = fd {
        if let Err(error) = send_fd(&stream, fd.as_raw_fd()) {
            // The ok=true frame already went out; without this log the
            // failure is invisible here and netd stalls to its timeout.
            tracing::warn!("fd channel failed to send fd for request {id}: {error:#}");
        }
    }
}

fn fd_pass_result(id: u64, ok: bool, error: Option<String>) -> DaemonToNetd {
    DaemonToNetd::FdResult { id, ok, error }
}

/// The pinned netns for a live workspace, refusing unknown workspaces
/// and DNS-only pushes. The pin (opened at push from the daemon's own
/// runtime metadata) makes pid reuse impossible: the fd names the
/// namespace, not the pid.
fn helper_netns(workspace_ip: IpAddr) -> Result<Arc<std::fs::File>, String> {
    gate_lock()
        .applied
        .get(&workspace_ip)
        .and_then(|applied| applied.netns.clone())
        .ok_or_else(|| format!("no live workspace for {workspace_ip}"))
}

/// Dial `dst` from the workspace netns with the upstream mark, so the
/// T3 DNAT skips the socket instead of looping it back and the T1
/// sets gate the leg exactly as if the workload had dialed it.
/// Runs on the request thread, which exits right after.
fn dial_for_workspace(
    workspace_ip: IpAddr,
    dst: std::net::SocketAddr,
    timeout: Duration,
) -> Result<std::os::fd::OwnedFd, String> {
    let netns = helper_netns(workspace_ip)?;
    // SAFETY: this thread serves one request and exits; the join
    // cannot leak into anything else.
    if unsafe { libc::setns(netns.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let domain = if dst.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|error| error.to_string())?;
    let mark: libc::c_uint = crate::network::ipam::NETD_UPSTREAM_MARK;
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    socket
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    // The peer supplies timeout_ms; an unbounded value would pin this
    // request slot (and netd's dial) indefinitely. Clamp to [1ms, 30s].
    let timeout = timeout
        .max(Duration::from_millis(1))
        .min(Duration::from_secs(30));
    socket
        .connect_timeout(&dst.into(), timeout)
        .map_err(|error| error.to_string())?;
    socket
        .set_nonblocking(false)
        .map_err(|error| error.to_string())?;
    Ok(socket.into())
}

/// Bind the T3 listener inside the workspace netns. Runs on the
/// request thread, which exits right after.
fn bind_for_workspace(workspace_ip: IpAddr) -> Result<std::os::fd::OwnedFd, String> {
    use std::net::{IpAddr as Ip, Ipv4Addr};
    let netns = helper_netns(workspace_ip)?;
    // SAFETY: this thread serves one request and exits; the join
    // cannot leak into anything else.
    if unsafe { libc::setns(netns.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|error| error.to_string())?;
    socket
        .set_reuse_address(true)
        .map_err(|error| error.to_string())?;
    socket
        .bind(&socket2::SockAddr::from(std::net::SocketAddr::from((
            Ip::V4(Ipv4Addr::UNSPECIFIED),
            crate::network::ipam::NETD_PROXY_PORT,
        ))))
        .map_err(|error| error.to_string())?;
    socket.listen(128).map_err(|error| error.to_string())?;
    socket
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    Ok(socket.into())
}
