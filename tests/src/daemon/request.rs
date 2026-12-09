use super::*;

use std::io::Write;
use std::os::unix::net::UnixStream;

#[test]
fn request_line_reads_under_the_deadline() {
    let (reader, mut writer) = UnixStream::pair().expect("socket pair");
    writer
        .write_all(b"GET /v1/daemon/health HTTP/1.1\n")
        .expect("write line");
    let line = read_request_line_with_deadline(&reader, Duration::from_secs(5)).expect("read line");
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
