//! The narrow `netd` control channel: JSON lines over one Unix socket.
//!
//! `netd` binds the socket; the daemon connects once and holds the
//! connection for the process lifetime. The daemon sends `{op}` lines,
//! `netd` replies with `{msg}` lines. N0 needs no workspace registration:
//! records carry the querier's source IP and the daemon attributes them.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::record::DecisionRecord;

pub const READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Daemon → `netd`. N0 needs only shutdown: liveness is the child's
/// exit status, and richer health checks arrive with N2 supervision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonToNetd {
    Shutdown,
}

/// `netd` → daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum NetdToDaemon {
    Ready {
        version: String,
        pid: u32,
        dns: std::net::SocketAddr,
    },
    Record(Box<DecisionRecord>),
    Stats(ForwarderStats),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwarderStats {
    pub queries: u64,
    pub forwarded: u64,
    pub dropped_malformed: u64,
    pub upstream_errors: u64,
    /// Records dropped because the daemon was not consuming (bounded
    /// channel): DNS keeps working, observability degrades loudly.
    pub records_dropped: u64,
}

/// Bind the control socket, replacing a stale one from a dead `netd`.
pub fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(UnixListener::bind(path)?)
}

pub fn connect(path: &Path) -> anyhow::Result<UnixStream> {
    Ok(UnixStream::connect(path)?)
}

pub fn send_line(stream: &mut UnixStream, value: &impl Serialize) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(())
}

/// Read one line, discounting nothing: a closed peer yields `Ok(None)`.
pub fn read_line(reader: &mut BufReader<UnixStream>) -> anyhow::Result<Option<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line))
}

/// Split a connected stream into a writer and a buffered reader sharing it.
///
/// `UnixStream::try_clone` gives an independent handle to the same socket;
/// the writer half sends `{op}` lines while the reader half consumes `{msg}`
/// lines, each from its own thread.
pub fn split(stream: UnixStream) -> anyhow::Result<(UnixStream, BufReader<UnixStream>)> {
    let reader = BufReader::new(stream.try_clone()?);
    Ok((stream, reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_messages_round_trip_over_a_socket() {
        let dir = std::env::temp_dir().join(format!("enclave-netd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("control.sock");
        let listener = bind(&path).expect("bind");
        let mut client = connect(&path).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let (mut server_write, mut client_read) =
            (server, BufReader::new(client.try_clone().unwrap()));

        send_line(&mut client, &DaemonToNetd::Shutdown).expect("send op");
        let mut server_read = BufReader::new(server_write.try_clone().unwrap());
        let line = read_line(&mut server_read).expect("read").expect("line");
        let decoded: DaemonToNetd = serde_json::from_str(&line).expect("decode");
        assert_eq!(decoded, DaemonToNetd::Shutdown);

        let record = DecisionRecord::monitor_dns(
            "example.com".to_string(),
            1,
            "10.200.0.10".parse().unwrap(),
            enclave_netpolicy::rule::Protocol::Udp,
            "1.1.1.1:53".parse().unwrap(),
        );
        send_line(&mut server_write, &NetdToDaemon::Record(Box::new(record))).expect("send record");
        let line = read_line(&mut client_read).expect("read").expect("line");
        let decoded: NetdToDaemon = serde_json::from_str(&line).expect("decode");
        assert!(matches!(decoded, NetdToDaemon::Record(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
