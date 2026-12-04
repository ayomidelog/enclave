//! Handling one client request.
//!
//! Every request speaks HTTP/1.1 on the socket. This layer reads the request
//! line, resolves the peer credentials, and hands the connection to the API,
//! which assigns the operation id, registers shutdown reporting, rate limits,
//! authorizes, dispatches, and answers.

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use enclave_protocol::http::HttpResponse;
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

use crate::operation;

use super::services;
use super::DaemonConfig;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Bound on the request head (request line plus headers). A peer that drips
/// bytes slower than this is dropped instead of holding a worker. The API
/// layer clears the deadline once the head has parsed, so upgraded streams
/// and long-poll responses are unaffected.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn handle_client(
    mut stream: UnixStream,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &services::DaemonServices,
    peer_uid_override: Option<u32>,
    connection: u64,
) -> Result<()> {
    crate::perf::record_request();
    operation::set_peer(None);
    operation::set_connection(Some(connection));
    let request_raw = match read_request_line(&stream) {
        Ok(Some(request_raw)) => request_raw,
        Ok(None) => return Ok(()),
        Err(err) => {
            // The request never parsed, so it has no id of its own. A fresh one
            // still lets the caller find the failure in the logs.
            write_http_error(&mut stream, ErrorCode::InvalidArgument, err.to_string())?;
            return Ok(());
        }
    };
    if !is_http_request(&request_raw) {
        write_http_error(
            &mut stream,
            ErrorCode::InvalidArgument,
            "expected an HTTP/1.1 request line; the pre-v1 JSON protocol is removed, see the 3.0 migration guide",
        )?;
        return Ok(());
    }
    let peer_uid = match peer_uid_override {
        Some(uid) => uid,
        None => {
            let (uid, gid, pid) =
                super::request::peer_creds(&stream).context("failed to resolve peer uid")?;
            operation::set_peer(Some((gid, pid)));
            uid
        }
    };
    super::api::handle_http(
        &mut stream,
        request_raw,
        config,
        shutdown,
        services,
        peer_uid,
        peer_uid_override.is_some(),
    )
}

fn write_http_error(
    stream: &mut UnixStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<()> {
    let error = ApiError::new(code, message.into());
    let status = error.status();
    let body = serde_json::to_vec(&Envelope::<serde_json::Value>::failure(
        operation::new_id(),
        error,
    ))
    .unwrap_or_else(|_| b"{}".to_vec());
    HttpResponse::json(status, body)
        .write_to(stream)
        .context("failed to write error response")
}

pub(super) fn peer_creds(stream: &UnixStream) -> Result<(u32, u32, i32)> {
    let creds =
        getsockopt(stream, PeerCredentials).context("getsockopt(PeerCredentials) failed")?;
    Ok((creds.uid(), creds.gid(), creds.pid()))
}

fn read_request_line(stream: &UnixStream) -> Result<Option<String>> {
    read_request_line_with_deadline(stream, REQUEST_HEAD_TIMEOUT)
}

fn read_request_line_with_deadline(
    stream: &UnixStream,
    deadline: Duration,
) -> Result<Option<String>> {
    // The timeout is a socket option, so the clone below and the header
    // parse that follows share it; the API layer clears it after the parse.
    stream
        .set_read_timeout(Some(deadline))
        .context("failed to arm the request deadline")?;
    let mut reader = stream.try_clone()?;
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let read = reader
            .read(&mut byte)
            .context("failed to read request line")?;
        if read == 0 {
            break;
        }
        raw.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if raw.len() > MAX_REQUEST_BYTES {
            bail!("request exceeds maximum size ({} bytes)", MAX_REQUEST_BYTES);
        }
    }

    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    if !raw.ends_with(b"\n") {
        bail!("request must be newline-terminated");
    }
    String::from_utf8(raw)
        .map(Some)
        .context("request line is not valid UTF-8")
}

fn is_http_request(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    matches!(method, "GET" | "PUT" | "POST" | "DELETE")
        && target.starts_with('/')
        && version.starts_with("HTTP/1.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn request_line_reads_under_the_deadline() {
        let (reader, mut writer) = UnixStream::pair().expect("socket pair");
        writer
            .write_all(b"GET /v1/daemon/health HTTP/1.1\n")
            .expect("write line");
        let line =
            read_request_line_with_deadline(&reader, Duration::from_secs(5)).expect("read line");
        assert_eq!(line.as_deref(), Some("GET /v1/daemon/health HTTP/1.1\n"));
    }

    #[test]
    fn silent_peer_hits_the_deadline() {
        let (reader, _held) = UnixStream::pair().expect("socket pair");
        let started = std::time::Instant::now();
        let error = read_request_line_with_deadline(&reader, Duration::from_millis(50))
            .expect_err("silent peer must time out");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "deadline did not fire promptly"
        );
        assert!(
            format!("{error:#}").contains("failed to read request line"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn partial_line_then_silence_hits_the_deadline() {
        let (reader, mut writer) = UnixStream::pair().expect("socket pair");
        writer.write_all(b"GET /v1/dae").expect("write partial");
        let error = read_request_line_with_deadline(&reader, Duration::from_millis(50))
            .expect_err("stalled peer must time out");
        assert!(
            format!("{error:#}").contains("failed to read request line"),
            "unexpected error: {error:#}"
        );
    }
}
