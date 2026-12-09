//! File-descriptor passing for the privileged helper channel.
//!
//! `netd` runs without privilege, so the daemon dials upstream
//! sockets and binds in-netns listeners on its behalf and passes the
//! finished sockets back over this channel. Framing is a u32
//! big-endian length plus JSON bytes; a successful reply is followed
//! by exactly one marker byte carrying exactly one fd via
//! `SCM_RIGHTS`. Both sides use these helpers, so the framing cannot
//! drift. Nothing here buffers: file descriptors arriving with a
//! message are lost if the reader over-reads past them.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::control::{DaemonToNetd, NetdToDaemon};

/// Marker byte sent alongside a passed fd. Any other byte (or a
/// missing fd) fails the receive.
const FD_MARKER: u8 = 0xFD;
/// Largest single frame accepted; requests and replies are small.
const MAX_FRAME: usize = 64 * 1024;

pub fn send_frame(stream: &mut UnixStream, json: &[u8]) -> io::Result<()> {
    if json.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    stream.write_all(&(json.len() as u32).to_be_bytes())?;
    stream.write_all(json)?;
    stream.flush()?;
    Ok(())
}

pub fn recv_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut json = vec![0u8; len];
    stream.read_exact(&mut json)?;
    Ok(json)
}

fn cmsg_space() -> usize {
    unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize }
}

/// Send one fd beside a marker byte. The receiver must call
/// [`recv_fd`] exactly once per success reply.
pub fn send_fd(stream: &UnixStream, fd: std::os::fd::RawFd) -> io::Result<()> {
    let marker = [FD_MARKER];
    let mut iov = libc::iovec {
        iov_base: marker.as_ptr() as *mut libc::c_void,
        iov_len: marker.len(),
    };
    let mut cmsg = vec![0u8; cmsg_space()];
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    header.msg_controllen = cmsg.len() as _;
    unsafe {
        let control = libc::CMSG_FIRSTHDR(&header);
        if control.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "cmsg too small"));
        }
        (*control).cmsg_level = libc::SOL_SOCKET;
        (*control).cmsg_type = libc::SCM_RIGHTS;
        (*control).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write(libc::CMSG_DATA(control) as *mut libc::c_int, fd);
        if libc::sendmsg(stream.as_raw_fd(), &header, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive the one fd beside a marker byte, taking ownership. Any
/// shape mismatch (wrong byte, missing or extra fds) fails closed.
pub fn recv_fd(stream: &mut UnixStream) -> io::Result<OwnedFd> {
    let mut marker = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: marker.as_mut_ptr() as *mut libc::c_void,
        iov_len: marker.len(),
    };
    let mut cmsg = vec![0u8; cmsg_space()];
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    header.msg_controllen = cmsg.len() as _;
    let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut header, 0) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    // Close every fd the kernel installed from the cmsg buffer before
    // failing: error returns previously leaked one fd per malformed
    // reply toward exhaustion.
    unsafe fn close_installed_fds(header: &libc::msghdr) {
        let mut control = libc::CMSG_FIRSTHDR(header);
        while !control.is_null() {
            if (*control).cmsg_level == libc::SOL_SOCKET && (*control).cmsg_type == libc::SCM_RIGHTS
            {
                // cmsg_len/CMSG_LEN are usize on glibc and u32 on musl;
                // normalize to usize for the arithmetic.
                let count = ((*control).cmsg_len as usize)
                    .saturating_sub(libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<libc::c_int>();
                let data = libc::CMSG_DATA(control) as *const libc::c_int;
                for index in 0..count {
                    let fd = *data.add(index);
                    if fd >= 0 {
                        libc::close(fd);
                    }
                }
            }
            control = libc::CMSG_NXTHDR(header, control);
        }
    }
    if received != 1 || marker[0] != FD_MARKER {
        unsafe { close_installed_fds(&header) };
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad fd marker"));
    }
    unsafe {
        let control = libc::CMSG_FIRSTHDR(&header);
        if control.is_null()
            || (*control).cmsg_level != libc::SOL_SOCKET
            || (*control).cmsg_type != libc::SCM_RIGHTS
        {
            close_installed_fds(&header);
            return Err(io::Error::new(io::ErrorKind::InvalidData, "fd missing"));
        }
        if !libc::CMSG_NXTHDR(&header, control).is_null() {
            close_installed_fds(&header);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extra fd refused",
            ));
        }
        let fd = std::ptr::read(libc::CMSG_DATA(control) as *const libc::c_int);
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad fd"));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// `netd`'s side: one short connection per request keeps routing
/// trivial (no id demultiplexing) at one local connect per dial.
#[derive(Debug, Clone)]
pub struct FdClient {
    path: PathBuf,
}

impl FdClient {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn channel_path(state_dir: &Path) -> PathBuf {
        state_dir.join("network").join("netd-fd.sock")
    }

    fn round_trip(&self, request: &NetdToDaemon, timeout: Duration) -> io::Result<OwnedFd> {
        let mut stream = UnixStream::connect(&self.path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let json = serde_json::to_vec(request)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        send_frame(&mut stream, &json)?;
        let reply = recv_frame(&mut stream)?;
        let result: DaemonToNetd = serde_json::from_slice(&reply)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        match result {
            DaemonToNetd::FdResult { ok: true, .. } => recv_fd(&mut stream),
            DaemonToNetd::FdResult {
                ok: false, error, ..
            } => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                error.unwrap_or_else(|| "privileged dial refused".to_string()),
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected fd-channel reply",
            )),
        }
    }

    /// A connected upstream socket, dialed from the workspace netns
    /// with the upstream mark by the daemon.
    pub fn dial(
        &self,
        workspace_ip: IpAddr,
        dst: SocketAddr,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0);
        let owned = self.round_trip(
            &NetdToDaemon::DialRequest {
                id,
                workspace_ip,
                dst,
                timeout_ms: timeout.as_millis().min(u128::from(u64::MAX)) as u64,
            },
            timeout + Duration::from_secs(5),
        )?;
        Ok(TcpStream::from(owned))
    }

    /// The T3 listener bound inside the workspace netns by the daemon.
    pub fn bind_listener(
        &self,
        workspace_ip: IpAddr,
        timeout: Duration,
    ) -> io::Result<TcpListener> {
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0);
        let owned = self.round_trip(&NetdToDaemon::BindRequest { id, workspace_ip }, timeout)?;
        Ok(TcpListener::from(owned))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_round_trip_carries_exactly_one() {
        let dir = std::env::temp_dir().join(format!("enclave-fdpass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("fd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let frame = recv_frame(&mut conn).expect("frame");
            assert_eq!(frame, b"ping");
            send_frame(&mut conn, b"pong").expect("reply");
            let (held, _) = std::os::unix::net::UnixStream::pair().expect("pair");
            send_fd(&conn, held.as_raw_fd()).expect("send fd");
        });
        let mut client = UnixStream::connect(&path).expect("connect");
        send_frame(&mut client, b"ping").expect("send");
        assert_eq!(recv_frame(&mut client).expect("recv"), b"pong");
        let owned = recv_fd(&mut client).expect("fd");
        assert!(owned.as_raw_fd() >= 0);
        server.join().expect("server");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_frames_refuse() {
        let dir = std::env::temp_dir().join(format!("enclave-fdpass-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("fd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            assert!(recv_frame(&mut conn).is_err());
        });
        let mut client = UnixStream::connect(&path).expect("connect");
        let big = vec![0u8; MAX_FRAME + 1];
        assert!(send_frame(&mut client, &big).is_err());
        // A lying length prefix also refuses on receive.
        use std::io::Write;
        client
            .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
            .expect("prefix");
        server.join().expect("server");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
