use super::*;

/// A filtered leg: plaintext TCP or a terminated TLS session. The
/// pump frames reads, writes verbatim, and closes; nothing in it
/// knows which transport it holds.
pub(crate) trait FilterStream: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn shutdown_both(&self) -> std::io::Result<()>;
    /// Half-close: shut the write side only, so the peer sees EOF after
    /// buffered bytes while replies can still arrive on this side.
    fn shutdown_write(&self) -> std::io::Result<()>;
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

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_reset(&self) {
        set_linger_zero(self);
        let _ = self.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.as_raw_fd()
    }
}
