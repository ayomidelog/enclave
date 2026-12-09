//! Event streams resume across daemon restarts without gaps.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn event_streams_resume_across_a_restart_without_gaps() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-event-resume");
    let socket_dir = state_dir("enclave-int-event-resume-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/resume",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/resume/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let before = collect_sse(&socket, 0, Duration::from_secs(5), usize::MAX);
    assert!(!before.is_empty(), "the daemon published no events");
    assert!(
        !before.iter().any(|(_, kind)| kind == "stream_gap"),
        "a fresh stream must not report a gap"
    );
    let cursor = before.iter().map(|(seq, _)| *seq).max().expect("cursor");
    assert!(
        state.join("events.jsonl").exists(),
        "events must be journaled to the state dir"
    );

    let pid = daemon.pid();
    daemon.cli_ok(&["daemon", "stop"]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "daemon pid {pid} did not exit after stop"
    );
    daemon.start();

    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/resume-after",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox after restart");

    let after = collect_sse(&socket, cursor, Duration::from_secs(10), 1);
    assert!(
        !after.is_empty(),
        "the resumed stream delivered nothing after seq {cursor}"
    );
    assert!(
        !after.iter().any(|(_, kind)| kind == "stream_gap"),
        "resuming inside the buffer must not report a gap"
    );
    assert_eq!(
        after[0].0,
        cursor + 1,
        "the resumed stream skipped sequences"
    );

    client
        .delete("/v1/sandboxes/resume")
        .expect("destroy sandbox");
    client
        .delete("/v1/sandboxes/resume-after")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn collect_sse(socket: &Path, since: u64, budget: Duration, limit: usize) -> Vec<(u64, String)> {
    let mut stream = UnixStream::connect(socket).expect("connect event stream");
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("event read timeout");
    write!(
        stream,
        "GET /v1/events?since={since} HTTP/1.1\r\nHost: enclave\r\nConnection: close\r\n\r\n"
    )
    .expect("write event request");
    let deadline = Instant::now() + budget;
    let mut text = String::new();
    let mut buffer = [0_u8; 4096];
    let mut events = Vec::new();
    while Instant::now() < deadline && events.len() < limit {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                text.push_str(&String::from_utf8_lossy(&buffer[..read]));
                events = parse_sse(&text);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                events = parse_sse(&text);
                if events.len() >= limit {
                    break;
                }
            }
            Err(error) => panic!("read event stream: {error}"),
        }
    }
    events
}

fn parse_sse(text: &str) -> Vec<(u64, String)> {
    let mut events = Vec::new();
    let mut seq = None;
    let mut kind = None;
    for line in text.lines() {
        if let Some(id) = line.strip_prefix("id: ") {
            seq = id.trim().parse().ok();
        } else if let Some(event) = line.strip_prefix("event: ") {
            kind = Some(event.trim().to_string());
        } else if line.is_empty() {
            if let (Some(seq), Some(kind)) = (seq.take(), kind.take()) {
                events.push((seq, kind));
            }
            seq = None;
            kind = None;
        }
    }
    events
}
