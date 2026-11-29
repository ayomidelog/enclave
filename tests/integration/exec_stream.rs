//! Framed exec: output while running, stdin, and cancellation.

use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::frame::FrameType;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn output_streams_before_the_command_exits_and_can_be_cancelled() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-exec-stream");
    let socket_dir = state_dir("enclave-int-exec-stream-socket");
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

    let started = Instant::now();
    let mut stream = client
        .exec_stream(
            "stream",
            "app",
            &[
                "/bin/sh".to_string(),
                "-lc".to_string(),
                "echo first; sleep 2; echo second".to_string(),
            ],
            "/home",
        )
        .expect("stream");
    assert!(!stream.job_id().is_empty(), "upgrade must report a job id");
    let mut first_at = None;
    let mut second_at = None;
    let mut exit_code = None;
    while let Some(frame) = stream.read_frame().expect("frame") {
        match frame.frame_type {
            FrameType::Meta => {
                let meta: serde_json::Value =
                    serde_json::from_slice(&frame.payload).expect("meta json");
                assert_eq!(meta["job_id"], stream.job_id());
            }
            FrameType::Stdout => {
                let text = String::from_utf8_lossy(&frame.payload);
                if text.contains("first") {
                    first_at = Some(started.elapsed());
                }
                if text.contains("second") {
                    second_at = Some(started.elapsed());
                }
            }
            FrameType::Exit => {
                let exit: serde_json::Value =
                    serde_json::from_slice(&frame.payload).expect("exit json");
                exit_code = exit["exit_code"].as_i64();
                break;
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    let first_at = first_at.expect("first output");
    let second_at = second_at.expect("second output");
    assert!(
        first_at < Duration::from_millis(1_500),
        "first output arrived at {first_at:?}, after the command should still be running"
    );
    assert!(
        second_at >= Duration::from_millis(1_800),
        "second output arrived at {second_at:?}, too early to prove streaming"
    );

    let mut stream = client
        .exec_stream(
            "stream",
            "app",
            &[
                "/bin/sh".to_string(),
                "-lc".to_string(),
                "read line; echo got:$line".to_string(),
            ],
            "/home",
        )
        .expect("stdin stream");
    stream.write_stdin(b"hello stdin\n").expect("stdin");
    stream.close_stdin().expect("stdin eof");
    let mut output = Vec::new();
    let mut exit_code = None;
    while let Some(frame) = stream.read_frame().expect("frame") {
        match frame.frame_type {
            FrameType::Stdout => output.extend_from_slice(&frame.payload),
            FrameType::Exit => {
                exit_code = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                    .expect("exit json")["exit_code"]
                    .as_i64();
                break;
            }
            _ => {}
        }
    }
    assert_eq!(String::from_utf8_lossy(&output).trim(), "got:hello stdin");
    assert_eq!(exit_code, Some(0));

    let started = Instant::now();
    let mut stream = client
        .exec_stream(
            "stream",
            "app",
            &["sleep".to_string(), "30".to_string()],
            "/home",
        )
        .expect("cancellable stream");
    stream.cancel().expect("cancel");
    let mut exit_code = None;
    while let Some(frame) = stream.read_frame().expect("frame") {
        if frame.frame_type == FrameType::Exit {
            exit_code = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                .expect("exit json")["exit_code"]
                .as_i64();
            break;
        }
    }
    assert_ne!(exit_code, Some(0), "cancel must not report success");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "cancel took {:?}",
        started.elapsed()
    );

    client
        .delete("/v1/sandboxes/stream")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
