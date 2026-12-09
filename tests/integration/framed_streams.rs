//! Framed file, log, and stats streams over enclave-stream/1.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::frame::FrameType;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn files_and_logs_stream_while_they_are_being_written() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-framed-streams");
    let socket_dir = state_dir("enclave-int-framed-streams-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/stream",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/stream/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    client
        .write_file("stream", "app", "/home/live.txt", b"first\n", true)
        .expect("write initial file");
    let mut file = client
        .stream_file("stream", "app", "/home/live.txt", true, 0)
        .expect("stream file");
    let first = read_until(&mut file, b"first");
    assert!(!first.is_empty(), "initial file bytes were not streamed");
    client
        .post(
            "/v1/sandboxes/stream/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "printf 'second\\n' >> /home/live.txt"]
            })),
        )
        .expect("append to file");
    let second = read_until(&mut file, b"second");
    assert!(
        String::from_utf8_lossy(&second).contains("second"),
        "appended file bytes were not streamed: {second:?}"
    );
    file.cancel().expect("cancel file stream");

    let mut logs = client
        .stream_logs("stream", "app", true, None)
        .expect("stream logs");
    let marker = "framed-log-line-from-exec";
    client
        .post(
            "/v1/sandboxes/stream/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", format!("echo {marker}")]
            })),
        )
        .expect("append to workspace log");
    let log = read_until(&mut logs, marker.as_bytes());
    assert!(
        String::from_utf8_lossy(&log).contains(marker),
        "appended workspace log was not streamed: {log:?}"
    );
    logs.cancel().expect("cancel log stream");

    let mut stats = client
        .stream_stats("stream", "app", 100)
        .expect("stream stats");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let frame = stats
            .read_frame()
            .expect("stats frame")
            .expect("stats stream ended");
        if frame.frame_type == FrameType::Event {
            let report: serde_json::Value =
                serde_json::from_slice(&frame.payload).expect("stats json");
            assert!(report["sandbox_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("stream-")));
            assert_eq!(report["name"], "app");
            break;
        }
        assert!(Instant::now() < deadline, "no stats event was streamed");
    }
    stats.cancel().expect("cancel stats stream");

    client
        .delete("/v1/sandboxes/stream")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn read_until(stream: &mut enclave_client::FrameStream, needle: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let frame = stream
            .read_frame()
            .expect("frame")
            .expect("stream ended before the expected bytes");
        match frame.frame_type {
            FrameType::Stdout => {
                output.extend_from_slice(&frame.payload);
                if contains(&output, needle) {
                    return output;
                }
            }
            FrameType::Exit => return output,
            FrameType::Error => panic!("stream error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_slow_consumer_is_bounded_by_window_credit() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-flow-control");
    let socket_dir = state_dir("enclave-int-flow-control-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/flow",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/flow/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    let metadata =
        enclave::workspace::workspace_metadata(&state, "flow", "app").expect("workspace metadata");
    let root = metadata
        .home_mount_source_path
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(&metadata.filesystem_path));
    let large = root.join("large.bin");
    let file = std::fs::File::create(&large).expect("create large file");
    file.set_len(64 * 1024 * 1024).expect("size large file");

    let baseline = daemon_rss_kib(daemon.pid());
    let mut stream = UnixStream::connect(&socket).expect("connect raw stream");
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("read timeout");
    stream
        .write_all(
            b"GET /v1/sandboxes/flow/workspaces/app/files/stream?path=%2Fhome%2Flarge.bin&follow=false&offset=0 HTTP/1.1\r\n\
              Host: enclave\r\nEnclave-Protocol: 1\r\nUpgrade: enclave-stream/1\r\n\
              Connection: Upgrade\r\n\r\n",
        )
        .expect("write upgrade");
    let mut header = Vec::new();
    let mut byte = [0_u8; 1];
    while !header.windows(4).any(|window| window == b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("read header");
        header.push(byte[0]);
        assert!(header.len() < 16 * 1024, "upgrade header was too large");
    }
    if !String::from_utf8_lossy(&header).starts_with("HTTP/1.1 101") {
        let mut body = Vec::new();
        let _ = stream.read_to_end(&mut body);
        panic!(
            "{} body={}",
            String::from_utf8_lossy(&header),
            String::from_utf8_lossy(&body)
        );
    }

    let mut received = 0_u64;
    let mut max_rss = baseline;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buffer = [0_u8; 16 * 1024];
    while Instant::now() < deadline {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                received += read as u64;
                max_rss = max_rss.max(daemon_rss_kib(daemon.pid()));
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => panic!("raw stream read failed: {error}"),
        }
    }
    let initial_credit = 256 * 1024_u64;
    assert!(
        received > 0 && received <= initial_credit + 64 * 1024,
        "server sent {received} bytes without a window grant"
    );
    assert!(
        max_rss.saturating_sub(baseline) < 32 * 1024,
        "daemon RSS grew from {baseline} KiB to {max_rss} KiB"
    );

    let window = [0x09, 0, 0, 0, 4, 0, 8, 0, 0];
    stream.write_all(&window).expect("grant window");
    let mut after_grant = 0_u64;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && after_grant == 0 {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => after_grant += read as u64,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => panic!("raw stream read failed after grant: {error}"),
        }
    }
    assert!(after_grant > 0, "a window grant did not resume the stream");
    drop(stream);

    client
        .delete("/v1/sandboxes/flow")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn daemon_rss_kib(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("daemon status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|line| line.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}
