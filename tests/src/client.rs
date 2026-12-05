use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use super::*;

#[derive(Default)]
struct SeenRequest {
    head: String,
    body: Vec<u8>,
}

/// Answer one HTTP request on a fresh socket, recording what arrived.
///
/// The client refuses a group/world writable socket and the test process may
/// run with a permissive umask, so the mode the daemon would set is set here
/// too.
fn serve_one_response(
    status: u16,
    body: &Value,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    Arc<Mutex<SeenRequest>>,
    std::thread::JoinHandle<()>,
) {
    let dir = std::env::temp_dir().join(format!("enclave-client-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create socket dir");
    let path = dir.join("manager.sock");
    let listener = UnixListener::bind(&path).expect("bind socket");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("restrict socket");
    let seen = Arc::new(Mutex::new(SeenRequest::default()));
    let reply = body.to_string();
    let worker_seen = Arc::clone(&seen);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept request");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        let mut raw = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => raw.extend_from_slice(&buffer[..read]),
            }
        }
        let head_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|at| at + 4)
            .unwrap_or(raw.len());
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let mut body = raw[head_end..].to_vec();
        while body.len() < length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => body.extend_from_slice(&buffer[..read]),
            }
        }
        *worker_seen.lock().expect("seen") = SeenRequest { head, body };
        let response = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
        stream
            .write_all(response.as_bytes())
            .expect("write response");
    });
    (dir, path, seen, server)
}

fn envelope(data: Value) -> Value {
    json!({
        "schema_version": 1,
        "ok": true,
        "operation_id": "op-test-1",
        "data": data,
    })
}

#[test]
fn send_request_issues_the_mapped_http_request() {
    let (dir, path, seen, server) = serve_one_response(200, &envelope(json!({"status": "ok"})));
    let value = send_request(&path, "daemon.health", json!({})).expect("health");
    assert_eq!(value, json!({"status": "ok"}));
    assert_eq!(last_operation_id().as_deref(), Some("op-test-1"));
    let seen = seen.lock().expect("seen");
    assert!(
        seen.head.starts_with("GET /v1/daemon/health HTTP/1.1\r\n"),
        "unexpected request: {}",
        seen.head
    );
    assert!(
        seen.head.contains("Idempotency-Key: "),
        "mutating-safe calls carry a key: {}",
        seen.head
    );
    assert!(
        seen.head.contains("Enclave-Protocol: 1"),
        "unexpected request: {}",
        seen.head
    );
    server.join().expect("server thread");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn send_request_posts_action_bodies() {
    let (dir, path, seen, server) = serve_one_response(
        200,
        &envelope(json!({
            "exit_code": 0,
            "stdout_base64": "aGk=",
            "stderr_base64": "",
            "mount_ns": "mnt:[1]",
            "pid_ns": "pid:[2]",
        })),
    );
    let params = json!({
        "sandbox": "demo",
        "workspace": "app",
        "command": ["echo", "hi"],
        "cwd": "/home",
    });
    let value = send_request(&path, "workspace.exec", params).expect("exec");
    assert_eq!(value["stdout"], json!("hi"));
    assert_eq!(value["mount_ns"], json!("mnt:[1]"));
    let seen = seen.lock().expect("seen");
    assert!(
        seen.head
            .starts_with("POST /v1/sandboxes/demo/workspaces/app/exec HTTP/1.1\r\n"),
        "unexpected request: {}",
        seen.head
    );
    let body: Value = serde_json::from_slice(&seen.body).expect("body");
    assert_eq!(body["command"], json!(["echo", "hi"]));
    server.join().expect("server thread");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn lists_actions_map_to_their_http_routes() {
    let cases = [
        (
            "network.lists.catalog",
            json!({}),
            "GET /v1/network/lists HTTP/1.1\r\n",
        ),
        (
            "network.lists.show",
            json!({"name": "team"}),
            "GET /v1/network/lists/team HTTP/1.1\r\n",
        ),
        (
            "network.lists.create",
            json!({"name": "team"}),
            "POST /v1/network/lists HTTP/1.1\r\n",
        ),
        (
            "network.lists.refresh",
            json!({"name": "team"}),
            "POST /v1/network/lists/refresh HTTP/1.1\r\n",
        ),
        (
            "network.lists.version",
            json!({"name": "team"}),
            "POST /v1/network/lists/team/versions HTTP/1.1\r\n",
        ),
        (
            "network.lists.entries",
            json!({"name": "team"}),
            "POST /v1/network/lists/team/entries HTTP/1.1\r\n",
        ),
        (
            "network.lists.channel",
            json!({"name": "team"}),
            "POST /v1/network/lists/team/channels HTTP/1.1\r\n",
        ),
        (
            "network.lists.delete",
            json!({"name": "team"}),
            "DELETE /v1/network/lists/team HTTP/1.1\r\n",
        ),
        (
            "network.lists.delete_version",
            json!({"name": "team", "version": "2"}),
            "DELETE /v1/network/lists/team/versions/2 HTTP/1.1\r\n",
        ),
        (
            "network.learn.show",
            json!({"sandbox": "demo", "workspace": "app", "top": 5}),
            "GET /v1/network/learn?sandbox=demo&workspace=app&top=5 HTTP/1.1\r\n",
        ),
        (
            "network.learn.generate",
            json!({"workspace": "app", "verdict": "would_deny"}),
            "GET /v1/network/learn/generate?workspace=app&verdict=would_deny HTTP/1.1\r\n",
        ),
        (
            "network.profiles.catalog",
            json!({}),
            "GET /v1/network/profiles HTTP/1.1\r\n",
        ),
        (
            "network.profiles.show",
            json!({"name": "strict"}),
            "GET /v1/network/profiles/strict HTTP/1.1\r\n",
        ),
        (
            "network.profiles.write",
            json!({"name": "strict"}),
            "PUT /v1/network/profiles/strict HTTP/1.1\r\n",
        ),
        (
            "network.profiles.delete",
            json!({"name": "strict"}),
            "DELETE /v1/network/profiles/strict HTTP/1.1\r\n",
        ),
    ];
    for (action, params, head) in cases {
        let (dir, path, seen, server) = serve_one_response(200, &envelope(json!({"status": "ok"})));
        send_request(&path, action, params).expect("mapped");
        let seen = seen.lock().expect("seen");
        assert!(
            seen.head.starts_with(head),
            "{action}: unexpected request: {}",
            seen.head
        );
        server.join().expect("server thread");
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn a_missing_socket_is_reported_as_unreachable() {
    let path = std::env::temp_dir().join(format!("enclave-missing-{}", uuid::Uuid::new_v4()));
    let err = send_request(&path, "ping", json!({})).expect_err("missing socket");

    assert!(is_daemon_unreachable(&err), "unexpected error: {err:#}");
    assert!(format!("{err:#}").contains("daemon socket not found"));
}

/// A socket file with nothing listening behind it is reported once, with a hint.
///
/// This is what a daemon that exited without cleaning up leaves behind. The reason
/// travels as the error's source, so it must not also be written into the message:
/// anyhow's alternate formatter prints the whole chain, and naming it twice is what
/// produced "Connection refused (os error 111): Connection refused (os error 111)".
#[test]
fn a_stale_socket_is_reported_once_with_a_way_out() {
    let dir = std::env::temp_dir().join(format!("enclave-stale-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create socket dir");
    let path = dir.join("manager.sock");
    // Bound and closed: the path exists and is a socket, and nothing is listening.
    let listener = UnixListener::bind(&path).expect("bind socket");
    drop(listener);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("restrict socket");

    let err = send_request(&path, "ping", json!({})).expect_err("stale socket");
    let rendered = format!("{err:#}");

    assert!(is_daemon_unreachable(&err), "unexpected error: {rendered}");
    assert!(
        rendered.contains("nothing listening"),
        "the message must say what the socket is: {rendered}"
    );
    assert!(
        rendered.contains("enclave daemon start"),
        "the message must name the way out: {rendered}"
    );
    // The errno appears exactly once, from the source and not from the message.
    assert_eq!(
        rendered.matches("Connection refused").count(),
        1,
        "the reason must not be repeated: {rendered}"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_daemon_that_answers_with_an_error_is_reachable() {
    let (dir, path, _, server) = serve_one_response(
        403,
        &json!({
            "schema_version": 1,
            "ok": false,
            "operation_id": "op-denied",
            "error": {
                "code": "POLICY_DENIED",
                "message": "policy denied action 'ping' for uid 0",
                "retryable": false,
            },
        }),
    );

    let err = send_request(&path, "ping", json!({})).expect_err("policy denial");
    assert!(!is_daemon_unreachable(&err), "unexpected error: {err:#}");
    assert!(
        format!("{err:#}").contains("policy denied"),
        "unexpected error: {err:#}"
    );

    server.join().expect("server thread");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_response_larger_than_the_old_ceiling_is_accepted() {
    // 600_000 bytes is the size the report used to reproduce the failure. It is
    // above the 512 KiB ceiling the old transport had and far below what a
    // `workspace exec` result may carry, so refusing it rejected a response the
    // daemon was entitled to send after the command had already run.
    use base64::Engine;
    let payload = base64::engine::general_purpose::STANDARD.encode("x".repeat(450_000));
    assert!(payload.len() > 512 * 1024);
    let (dir, path, _, server) = serve_one_response(
        200,
        &envelope(json!({
            "exit_code": 0,
            "stdout_base64": payload,
            "stderr_base64": "",
        })),
    );

    let value = send_request(
        &path,
        "workspace.exec",
        json!({ "sandbox": "s", "workspace": "w", "command": ["true"] }),
    )
    .expect("large response");

    assert_eq!(value["stdout"].as_str().expect("stdout").len(), 450_000);
    server.join().expect("server thread");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn foreground_exec_outlives_the_daemon_helper_deadline() {
    let foreground = request_read_timeout("workspace.exec", &json!({"command": ["sleep", "60"]}));
    let helper_deadline = crate::deadlines::helper_response().get();

    assert!(
        foreground >= helper_deadline + DAEMON_RESPONSE_MARGIN,
        "the client timeout ({foreground:?}) must leave the daemon time to report its {helper_deadline:?} helper deadline"
    );
}

#[test]
fn background_exec_keeps_the_short_transport_timeout() {
    let background = request_read_timeout("workspace.exec", &json!({"background": true}));

    assert_eq!(background, CLIENT_IO_TIMEOUT);
}

#[test]
fn ordinary_requests_keep_the_short_transport_timeout() {
    assert_eq!(request_read_timeout("ping", &json!({})), CLIENT_IO_TIMEOUT);
    assert_eq!(
        request_read_timeout("workspace.cp", &json!({})),
        CLIENT_IO_TIMEOUT
    );
}

#[test]
fn a_configured_helper_deadline_still_bounds_the_client() {
    let deadline = crate::deadlines::helper_response();
    let foreground = request_read_timeout("workspace.exec", &json!({}));

    assert_eq!(foreground, deadline.get() + DAEMON_RESPONSE_MARGIN);
    assert!(foreground > CLIENT_IO_TIMEOUT);
}
