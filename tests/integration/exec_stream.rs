//! Framed exec: output while running, stdin, and cancellation.

use std::time::{Duration, Instant};

use enclave_client::{Client, ExecStreamOptions};
use enclave_protocol::frame::FrameType;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn exec_streams_output_stdin_pty_resize_and_cancel() {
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

    let mut stream = client
        .exec_stream_with_options(
            "stream",
            "app",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if [ -t 0 ]; then echo IS_TTY; else echo NOT_TTY; fi; \
                 echo PID:$$; stty size; read line; echo R:$line; stty size; \
                 read line; stty size; echo DONE"
                    .to_string(),
            ],
            ExecStreamOptions {
                cwd: "/home".to_string(),
                pty: true,
                rows: 24,
                cols: 80,
            },
        )
        .expect("pty stream");
    let mut output = Vec::new();
    let mut sent_stdin = false;
    let mut resized = false;
    let mut exit_code = None;
    while let Some(frame) = stream.read_frame().expect("frame") {
        match frame.frame_type {
            FrameType::Meta => {
                let meta: serde_json::Value =
                    serde_json::from_slice(&frame.payload).expect("meta json");
                assert_eq!(meta["pty"], true);
            }
            FrameType::Stdout => {
                output.extend_from_slice(&frame.payload);
                let text = String::from_utf8_lossy(&output);
                if text.contains("IS_TTY") && text.contains("24 80") && !sent_stdin {
                    stream.write_stdin(b"hello\n").expect("pty stdin");
                    sent_stdin = true;
                }
                if text.contains("R:hello") && !resized {
                    stream.resize(100, 40).expect("resize");
                    stream.write_stdin(b"size\n").expect("pty stdin");
                    resized = true;
                }
            }
            FrameType::Exit => {
                exit_code = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                    .expect("exit json")["exit_code"]
                    .as_i64();
                break;
            }
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("IS_TTY"), "no pty: {text}");
    let pid = text
        .split("PID:")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .and_then(|line| line.trim().parse::<u32>().ok());
    assert!(
        pid.is_some_and(|pid| pid < 1000),
        "command did not join the workspace pid namespace: {text}"
    );
    assert!(text.contains("24 80"), "initial size missing: {text}");
    assert!(text.contains("R:hello"), "pty stdin missing: {text}");
    assert!(text.contains("40 100"), "resize missing: {text}");
    assert!(text.contains("DONE"), "command did not finish: {text}");
    assert_eq!(exit_code, Some(0));

    let started = Instant::now();
    let mut stream = client
        .exec_stream_with_options(
            "stream",
            "app",
            &["sleep".to_string(), "30".to_string()],
            ExecStreamOptions {
                pty: true,
                ..ExecStreamOptions::default()
            },
        )
        .expect("pty cancellable stream");
    stream.cancel().expect("cancel pty");
    let mut exit_code = None;
    while let Some(frame) = stream.read_frame().expect("frame") {
        if frame.frame_type == FrameType::Exit {
            exit_code = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                .expect("exit json")["exit_code"]
                .as_i64();
            break;
        }
    }
    assert_ne!(exit_code, Some(0), "pty cancel must not report success");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "pty cancel took {:?}",
        started.elapsed()
    );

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

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_killed_client_leaves_no_running_exec() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-exec-killed-client");
    let socket_dir = state_dir("enclave-int-exec-killed-client-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/killed",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/killed/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let mut stream = client
        .exec_stream(
            "killed",
            "app",
            &["sleep".to_string(), "30".to_string()],
            "/home",
        )
        .expect("stream");
    let meta = stream.read_frame().expect("frame").expect("meta frame");
    assert_eq!(meta.frame_type, FrameType::Meta);

    let appeared = Instant::now() + Duration::from_secs(5);
    while Instant::now() < appeared && !sleep_is_listed(&client) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(sleep_is_listed(&client), "the exec never started");

    drop(stream);
    let gone = Instant::now() + Duration::from_secs(2);
    while Instant::now() < gone && sleep_is_listed(&client) {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !sleep_is_listed(&client),
        "the exec outlived its dead client"
    );

    client
        .delete("/v1/sandboxes/killed")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_disconnected_unary_exec_leaves_no_running_process() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-exec-unary-disconnect");
    let socket_dir = state_dir("enclave-int-exec-unary-disconnect-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/unary",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/unary/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let mut raw = std::os::unix::net::UnixStream::connect(&socket).expect("raw socket");
    raw.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("read timeout");
    let body = json!({ "argv": ["sleep", "30"] }).to_string();
    use std::io::Write;
    write!(
        raw,
        "POST /v1/sandboxes/unary/workspaces/app/exec HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .expect("write exec request");

    let appeared = Instant::now() + Duration::from_secs(10);
    while Instant::now() < appeared && !unary_sleep_is_listed(&client) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(unary_sleep_is_listed(&client), "the exec never started");

    drop(raw);
    let gone = Instant::now() + Duration::from_secs(5);
    while Instant::now() < gone && unary_sleep_is_listed(&client) {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !unary_sleep_is_listed(&client),
        "the exec outlived its disconnected client"
    );

    client
        .delete("/v1/sandboxes/unary")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn unary_sleep_is_listed(client: &Client) -> bool {
    let processes = client
        .get("/v1/sandboxes/unary/workspaces/app/processes")
        .expect("processes");
    processes
        .as_array()
        .map(|items| {
            items.iter().any(|process| {
                process["command"]
                    .as_str()
                    .is_some_and(|command| command.contains("sleep"))
            })
        })
        .unwrap_or(false)
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn listed_processes_carry_their_exec_operation_id() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-exec-operation-link");
    let socket_dir = state_dir("enclave-int-exec-operation-link-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/linked",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/linked/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let mut stream = client
        .exec_stream(
            "linked",
            "app",
            &["sleep".to_string(), "30".to_string()],
            "/home",
        )
        .expect("stream");
    let meta = stream.read_frame().expect("frame").expect("meta frame");
    assert_eq!(meta.frame_type, FrameType::Meta);
    let operation_id = serde_json::from_slice::<serde_json::Value>(&meta.payload)
        .expect("meta json")["operation_id"]
        .as_str()
        .expect("operation id")
        .to_string();

    let deadline = Instant::now() + Duration::from_secs(10);
    let linked = loop {
        let processes = client
            .get("/v1/sandboxes/linked/workspaces/app/processes")
            .expect("processes");
        let found = processes.as_array().and_then(|items| {
            items.iter().find(|process| {
                process["command"]
                    .as_str()
                    .is_some_and(|command| command.contains("sleep"))
                    && process["exec_operation_id"].as_str() == Some(operation_id.as_str())
            })
        });
        if found.is_some() {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(linked, "no sleep process carried operation {operation_id}");

    drop(stream);
    client
        .delete("/v1/sandboxes/linked")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_silent_stream_client_is_reaped_and_the_daemon_stays_usable() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-exec-silent-client");
    let socket_dir = state_dir("enclave-int-exec-silent-client-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_env(
        &[
            ("ENCLAVE_STREAM_CLIENT_LIVENESS_SECS", "3"),
            ("ENCLAVE_RECONCILE_INTERVAL_SECS", "1"),
        ],
        &["--sweep-interval-secs", "1"],
    );
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/silent",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/silent/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let process_listed = |client: &Client| -> bool {
        let processes = client
            .get("/v1/sandboxes/silent/workspaces/app/processes")
            .expect("processes");
        processes
            .as_array()
            .map(|items| {
                items.iter().any(|process| {
                    process["command"]
                        .as_str()
                        .is_some_and(|command| command.contains("sleep"))
                })
            })
            .unwrap_or(false)
    };
    let health = |client: &Client| client.get("/v1/daemon/health").expect("health");
    let stream_listed = |report: &serde_json::Value| -> bool {
        report["active_operations"]
            .as_array()
            .map(|operations| {
                operations
                    .iter()
                    .any(|operation| operation["action"] == "workspace.exec.stream")
            })
            .unwrap_or(false)
    };

    // A stream whose client stops answering without closing its socket:
    // the ExecStream object stays alive (the socket stays open, as it
    // would held by a connection pool after its owner died) but nothing
    // reads frames, so no Ping is answered and no EOF arrives.
    let mut stream = client
        .exec_stream(
            "silent",
            "app",
            &["sleep".to_string(), "120".to_string()],
            "/home",
        )
        .expect("stream");
    let meta = stream.read_frame().expect("frame").expect("meta frame");
    assert_eq!(meta.frame_type, FrameType::Meta);
    wait_until(Duration::from_secs(10), || process_listed(&client));

    let report = health(&client);
    assert!(
        stream_listed(&report),
        "the attached stream should be registered: {report}"
    );

    // Past the liveness deadline the daemon cancels the command group and
    // deregisters the operation; the control plane answers throughout.
    wait_until(Duration::from_secs(30), || !process_listed(&client));
    wait_until(Duration::from_secs(30), || !stream_listed(&health(&client)));
    drop(stream);

    // The reconciler records runs with bounded lag instead of being
    // starved by the in-flight stream, and health no longer calls the
    // daemon wedged over a stream's age.
    for _ in 0..2 {
        wait_until(Duration::from_secs(20), || {
            health(&client)["checks"].as_array().is_some_and(|checks| {
                checks.iter().any(|check| {
                    check["name"] == "reconciler"
                        && check["lag_ms"].as_u64().is_some_and(|lag| lag < 10_000)
                })
            })
        });
        std::thread::sleep(Duration::from_secs(2));
    }
    let report = health(&client);
    assert_eq!(report["wedge_detector"]["stalled"], false, "{report}");

    // A fresh stream still completes.
    let mut stream = client
        .exec_stream(
            "silent",
            "app",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo still-alive".to_string(),
            ],
            "/home",
        )
        .expect("fresh stream");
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
    assert_eq!(String::from_utf8_lossy(&output).trim(), "still-alive");
    assert_eq!(exit_code, Some(0));

    // A command that daemonizes: the shell exits at once while its sleep
    // grandchild keeps the output pipes open. The handler must finish and
    // deregister (its pump joins are bounded) instead of waiting forever
    // on pipes nobody will close.
    let mut stream = client
        .exec_stream(
            "silent",
            "app",
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 120 & echo bg-started".to_string(),
            ],
            "/home",
        )
        .expect("daemonizing stream");
    let started = Instant::now();
    let mut exit_code = None;
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "daemonizing stream never finished"
        );
        match stream.read_frame().expect("frame") {
            Some(frame) if frame.frame_type == FrameType::Exit => {
                exit_code = serde_json::from_slice::<serde_json::Value>(&frame.payload)
                    .expect("exit json")["exit_code"]
                    .as_i64();
                break;
            }
            Some(_) => continue,
            None => break,
        }
    }
    assert_eq!(
        exit_code,
        Some(0),
        "the stream finishes when its command exits, grandchild notwithstanding"
    );
    wait_until(Duration::from_secs(30), || !stream_listed(&health(&client)));

    client
        .delete("/v1/sandboxes/silent")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "condition was not met in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sleep_is_listed(client: &Client) -> bool {
    let processes = client
        .get("/v1/sandboxes/killed/workspaces/app/processes")
        .expect("processes");
    processes
        .as_array()
        .map(|items| {
            items.iter().any(|process| {
                process["command"]
                    .as_str()
                    .is_some_and(|command| command.contains("sleep"))
            })
        })
        .unwrap_or(false)
}
