use super::*;

/// Serve the privileged helper channel: `netd` cannot `setns` or mark
/// sockets, so it asks here and the daemon dials upstream sockets and
/// binds in-netns listeners on its behalf, passing the finished
/// sockets back. One thread per connection, one request per
/// connection: the handler thread joins the workspace netns itself
/// and exits after replying, so the join cannot leak anywhere.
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
    std::thread::Builder::new()
        .name("netd-fd-channel".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        std::thread::Builder::new()
                            .name("netd-fd-request".to_string())
                            .spawn(move || serve_fd_request(stream))
                            .ok();
                    }
                    Err(error) => tracing::debug!("fd channel accept failed: {error:#}"),
                }
            }
        })
        .context("failed to spawn fd channel")?;
    Ok(())
}

fn serve_fd_request(stream: std::os::unix::net::UnixStream) {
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
        Ok(_) => return,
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
        let _ = send_fd(&stream, fd.as_raw_fd());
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
    socket
        .connect_timeout(&dst.into(), timeout.max(Duration::from_millis(1)))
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
