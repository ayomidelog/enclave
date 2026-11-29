//! Credential scrubbing for exec, file, and log streams.

use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;

use enclave::auth::{AuthManager, TokenScope};
use enclave_client::Client;
use enclave_protocol::frame::FrameType;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

const CANARY: &str = "hunter2-stream-canary-value";

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn authenticated_streams_scrub_values_split_across_frames() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-auth-streams");
    let socket_dir = state_dir("enclave-int-auth-streams-socket");
    prepare_cached_rootfs(&state, "bookworm");
    AuthManager::new(&state)
        .store_token(
            &TokenScope::User("alice".to_string()),
            "netflix-password",
            CANARY,
            false,
        )
        .expect("store token");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/auth",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/auth/workspaces/vault",
            Some(&json!({
                "owner": "alice",
                "env_tokens": ["NETFLIX_PASSWORD"]
            })),
        )
        .expect("ensure workspace");

    let mut exec = client
        .exec_stream(
            "auth",
            "vault",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf '%.7s' \"$NETFLIX_PASSWORD\"; sleep 0.3; \
                 printf '%s\\n' \"${NETFLIX_PASSWORD#???????}\""
                    .to_string(),
            ],
            "/home",
        )
        .expect("open exec stream");
    let output = read_all_exec(&mut exec);
    assert!(
        !String::from_utf8_lossy(&output).contains(CANARY),
        "exec stream leaked the token: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output).contains("[REDACTED]"),
        "exec stream did not report redaction: {output:?}"
    );

    client
        .post(
            "/v1/sandboxes/auth/workspaces/vault/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "head -c 65530 /dev/zero | tr '\\0' x > /home/secret.txt; \
                     printf '%s' \"$NETFLIX_PASSWORD\" >> /home/secret.txt"
                ]
            })),
        )
        .expect("create a file with a boundary-spanning token");
    let mut file = client
        .stream_file("auth", "vault", "/home/secret.txt", false, 0)
        .expect("open file stream");
    let content = read_all(&mut file);
    assert!(
        !content
            .windows(CANARY.len())
            .any(|window| window == CANARY.as_bytes()),
        "file stream leaked the token"
    );
    assert!(
        content.windows(10).any(|window| window == b"[REDACTED]"),
        "file stream did not redact the value"
    );

    let workspace = enclave::workspace::workspace_metadata(&state, "auth", "vault")
        .expect("workspace metadata");
    let log_path = std::path::PathBuf::from(workspace.workspace_path).join("runtime/session.log");
    let mut logs = client
        .stream_logs("auth", "vault", true, None)
        .expect("open log stream");
    let mut log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .expect("open session log");
    log_file
        .write_all(&CANARY.as_bytes()[..7])
        .expect("write log prefix");
    log_file.flush().expect("flush log prefix");
    std::thread::sleep(Duration::from_millis(300));
    log_file
        .write_all(&CANARY.as_bytes()[7..])
        .expect("write log suffix");
    log_file.flush().expect("flush log suffix");
    let logs_seen = read_until(&mut logs, b"[REDACTED]");
    assert!(
        !logs_seen
            .windows(CANARY.len())
            .any(|window| window == CANARY.as_bytes()),
        "log stream leaked the token: {logs_seen:?}"
    );
    assert!(
        logs_seen.windows(10).any(|window| window == b"[REDACTED]"),
        "log stream did not redact the value"
    );
    logs.cancel().expect("cancel logs");

    client
        .delete("/v1/sandboxes/auth")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn read_all_exec(stream: &mut enclave_client::ExecStream) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let Some(frame) = stream.read_frame().expect("frame") else {
            break;
        };
        match frame.frame_type {
            FrameType::Stdout | FrameType::Stderr => output.extend_from_slice(&frame.payload),
            FrameType::Exit => break,
            FrameType::Error => panic!("stream error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
    output
}

fn read_all(stream: &mut enclave_client::FrameStream) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let Some(frame) = stream.read_frame().expect("frame") else {
            break;
        };
        match frame.frame_type {
            FrameType::Stdout | FrameType::Stderr => output.extend_from_slice(&frame.payload),
            FrameType::Exit => break,
            FrameType::Error => panic!("stream error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
    output
}

fn read_until(stream: &mut enclave_client::FrameStream, needle: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let Some(frame) = stream.read_frame().expect("frame") else {
            break;
        };
        match frame.frame_type {
            FrameType::Stdout => {
                output.extend_from_slice(&frame.payload);
                if output.windows(needle.len()).any(|window| window == needle) {
                    return output;
                }
            }
            FrameType::Exit => break,
            FrameType::Error => panic!("stream error: {}", String::from_utf8_lossy(&frame.payload)),
            _ => {}
        }
    }
    output
}
