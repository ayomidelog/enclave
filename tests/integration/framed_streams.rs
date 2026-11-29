//! Framed file, log, and stats streams over enclave-stream/1.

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
