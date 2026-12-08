use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

fn capture(
    body: &str,
) -> (
    std::path::PathBuf,
    std::sync::mpsc::Receiver<String>,
    std::thread::JoinHandle<()>,
) {
    let dir = std::env::temp_dir().join(format!(
        "enclave-client-resources-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("manager.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let body = body.to_string();
    let (send, recv) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || loop {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).expect("read");
            if read == 0 {
                break None;
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break Some(end + 4);
            }
        };
        let Some(header_end) = header_end else {
            break;
        };
        let text = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let content_length = text
            .lines()
            .filter_map(|header| header.strip_prefix("Content-Length:"))
            .filter_map(|value| value.trim().parse::<usize>().ok())
            .next()
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).expect("read body");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        if send
            .send(String::from_utf8_lossy(&request).into_owned())
            .is_err()
        {
            break;
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        if stream.write_all(response.as_bytes()).is_err() {
            break;
        }
    });
    (path, recv, handle)
}

fn ok(data: &str) -> String {
    format!("{{\"schema_version\":1,\"ok\":true,\"operation_id\":\"op-1\",\"data\":{data}}}")
}

fn request_line(raw: &str) -> &str {
    raw.lines().next().unwrap_or("")
}

fn request_body(raw: &str) -> &str {
    raw.split("\r\n\r\n").nth(1).unwrap_or("")
}

#[test]
fn resources_hit_their_routes() {
    let (path, requests, _server) = capture(&ok("{}"));
    let client = Client::new(&path);
    client.sandbox("demo").get().expect("sandbox get");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/sandboxes/demo HTTP/1.1"
    );
    client
        .sandbox("demo")
        .workspace("app")
        .exec(&["true".to_string()], &serde_json::json!({}))
        .expect("exec");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "POST /v1/sandboxes/demo/workspaces/app/exec HTTP/1.1"
    );
    client
        .sandbox("demo")
        .workspace("app")
        .snapshots()
        .delete("snap-1")
        .expect("snapshot delete");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "DELETE /v1/sandboxes/demo/workspaces/app/snapshots/snap-1 HTTP/1.1"
    );
    client.operations().get("op-9").expect("operation get");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/operations/op-9 HTTP/1.1"
    );
    client
        .sandbox("demo")
        .workspace("app")
        .network_summary()
        .expect("network summary");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/sandboxes/demo/workspaces/app/network/summary HTTP/1.1"
    );
    client
        .sandbox("demo")
        .workspace("app")
        .network_log(Some("deny"), 7, 25)
        .expect("network log");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/sandboxes/demo/workspaces/app/network/log?since_seq=7&limit=25&verdict=deny HTTP/1.1"
    );
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn mutating_routes_send_keys_and_canonical_bodies() {
    let (path, requests, _server) = capture(&ok("{}"));
    let client = Client::new(&path);
    let workspace = client.sandbox("demo").workspace("app");

    workspace.kill_process(4242).expect("kill");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "POST /v1/sandboxes/demo/workspaces/app/processes/4242/kill HTTP/1.1"
    );
    assert!(raw.contains("Idempotency-Key: "), "kill carries a key");

    workspace.signal_process(4242, "TERM").expect("signal");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "POST /v1/sandboxes/demo/workspaces/app/processes/4242/signal HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "signal": "TERM" })
    );

    workspace.kill_all_processes(1500).expect("kill all");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "POST /v1/sandboxes/demo/workspaces/app/processes/kill-all HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "grace_ms": 1500 })
    );

    workspace.clone_to("copy", Some("snap-1")).expect("clone");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "POST /v1/sandboxes/demo/workspaces/app/clone HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "as": "copy", "from_snapshot": "snap-1" })
    );

    workspace
        .clone_many(
            &["a".to_string(), "b".to_string()],
            &crate::CloneOptions {
                quiesce: true,
                keep_partial: true,
                ..crate::CloneOptions::default()
            },
        )
        .expect("clone many");
    let raw = requests.recv().expect("request");
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({
            "names": ["a", "b"],
            "quiesce": true,
            "keep_partial": true,
        })
    );

    workspace
        .snapshots()
        .upload_chunk("sess", 0, true, b"bytes", Some("snap-9"), false)
        .expect("upload chunk");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "POST /v1/sandboxes/demo/workspaces/app/snapshots/import-stream?session=sess&offset=0&final=true&replace=false&name=snap-9 HTTP/1.1"
    );
    assert_eq!(request_body(&raw), "bytes");

    workspace.snapshots().create(None).expect("snapshot create");
    let raw = requests.recv().expect("request");
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({})
    );

    client
        .sandbox("demo")
        .ensure(&serde_json::json!({ "idempotency_key": "key-1", "start": true }))
        .expect("ensure");
    let raw = requests.recv().expect("request");
    assert!(raw.contains("Idempotency-Key: key-1"), "explicit key wins");
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "start": true }),
        "the key is a header, not a body field"
    );
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn shutdown_project_posts_its_spec() {
    let (path, requests, _server) = capture(&ok("{}"));
    let client = Client::new(&path);
    client
        .shutdown_project(&serde_json::json!({ "mode": "pause" }))
        .expect("shutdown");
    let raw = requests.recv().expect("request");
    assert_eq!(request_line(&raw), "POST /v1/project/shutdown HTTP/1.1");
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "mode": "pause" })
    );
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn delete_waiting_sends_the_wait_budget() {
    let (path, requests, _server) = capture(&ok("{}"));
    let client = Client::new(&path);
    client
        .sandbox("demo")
        .workspace("app")
        .delete_waiting(500)
        .expect("delete waiting");
    let raw = requests.recv().expect("request");
    assert_eq!(
        request_line(&raw),
        "DELETE /v1/sandboxes/demo/workspaces/app HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
        serde_json::json!({ "wait_for_leases_ms": 500 })
    );
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn deletes_return_the_daemon_response_verbatim() {
    let (path, _requests, _server) = capture(&ok("{\"changed\":true,\"operation_id\":\"op-9\"}"));
    let client = Client::new(&path);
    let deleted = client.sandbox("demo").delete().expect("delete");
    assert_eq!(deleted["operation_id"], "op-9");
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn exec_and_resize_reject_non_object_options() {
    let (path, _requests, _server) = capture(&ok("{}"));
    let client = Client::new(&path);
    let workspace = client.sandbox("demo").workspace("app");
    let error = workspace
        .exec(&["true".to_string()], &serde_json::json!(["nope"]))
        .expect_err("non-object exec options must fail");
    assert!(matches!(error, ClientError::Protocol(_)));
    let error = workspace
        .resize(&serde_json::json!("nope"), true)
        .expect_err("non-object resize limits must fail");
    assert!(matches!(error, ClientError::Protocol(_)));
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn retry_rejects_zero_attempts_and_backoff_saturates() {
    let result: Result<(), ClientError> = with_retry(|| Ok(()), 0);
    assert!(matches!(result, Err(ClientError::Protocol(_))));
    assert_eq!(backoff_ms(0), 100);
    assert_eq!(backoff_ms(1), 200);
    assert_eq!(backoff_ms(100), 30_000);
}

#[test]
fn wait_for_returns_terminal_states_and_times_out() {
    let (path, _requests, _server) = capture(&ok(
        "{\"state\":\"succeeded\",\"phases\":[{\"name\":\"run\"}]}",
    ));
    let client = Client::new(&path);
    let mut progress = 0;
    let operation = client
        .operations()
        .wait_for("op-1", std::time::Duration::from_secs(5), |_| progress += 1)
        .expect("terminal operation");
    assert_eq!(operation["state"], "succeeded");
    assert_eq!(progress, 1, "the first observation fires once");
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));

    let (path, _requests, _server) = capture(&ok("{\"state\":\"running\",\"phases\":[]}"));
    let client = Client::new(&path);
    let error = client
        .operations()
        .wait_for("op-1", std::time::Duration::from_millis(0), |_| {})
        .expect_err("a running operation must time out");
    assert!(matches!(error, ClientError::Protocol(_)));
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn segment_encodes_paths() {
    assert_eq!(segment("demo"), "demo");
    assert_eq!(segment("my app"), "my%20app");
    assert_eq!(segment("a/b?c"), "a%2Fb%3Fc");
}

#[test]
fn events_yield_parsed_payloads() {
    let dir = std::env::temp_dir().join(format!(
        "enclave-client-events-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("manager.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).expect("read");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: x\ndata: {\"seq\":1}\n\ndata: {\"seq\":2}\n\n",
            )
            .expect("write");
    });
    let client = Client::new(&path);
    let mut events = client.events(Some(0)).expect("open stream");
    assert_eq!(
        events.next_event().expect("first").expect("parse")["seq"],
        1
    );
    assert_eq!(
        events.next_event().expect("second").expect("parse")["seq"],
        2
    );
    handle.join().expect("server");
    assert!(
        events.next_event().is_none(),
        "a closed stream ends the iterator"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn retry_stops_on_success_and_on_fatal_errors() {
    let mut calls = 0;
    let value = with_retry(
        || {
            calls += 1;
            if calls < 3 {
                return Err(ClientError::Api(
                    enclave_protocol::ApiError::new(enclave_protocol::ErrorCode::QueueFull, "busy")
                        .with_retry_after_ms(1),
                ));
            }
            Ok("done")
        },
        5,
    );
    assert_eq!(value.expect("retried"), "done");
    assert_eq!(calls, 3);
    let mut fatal_calls = 0;
    let result: Result<(), ClientError> = with_retry(
        || {
            fatal_calls += 1;
            Err(ClientError::Api(enclave_protocol::ApiError::new(
                enclave_protocol::ErrorCode::InvalidArgument,
                "bad",
            )))
        },
        5,
    );
    assert!(result.is_err());
    assert_eq!(fatal_calls, 1);
}

#[test]
fn projects_read_usage_and_history() {
    let (path, requests, _server) = capture(&ok("[]"));
    let client = Client::new(&path);
    client.projects().usage("acme").expect("usage");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/projects/acme/usage HTTP/1.1"
    );
    client
        .projects()
        .usage_history(
            "acme",
            &UsageHistoryOptions {
                from: Some("2026-12-07T00:00:00Z".to_string()),
                to: None,
                granularity: Some("hour".to_string()),
            },
        )
        .expect("history");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/projects/acme/usage/history?from=2026-12-07T00%3A00%3A00Z&granularity=hour HTTP/1.1"
    );
}

#[test]
fn sandbox_services_hits_its_route() {
    let (path, requests, _server) = capture(&ok("[]"));
    let client = Client::new(&path);
    client.sandbox("demo").services().expect("services");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/sandboxes/demo/services HTTP/1.1"
    );
}

#[test]
fn sandbox_mesh_links_hit_their_routes() {
    let (path, requests, _server) = capture(&ok("[]"));
    let client = Client::new(&path);
    let sandbox = client.sandbox("demo");
    sandbox.mesh_links().expect("list");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "GET /v1/sandboxes/demo/mesh/links HTTP/1.1"
    );
    sandbox.mesh_add("a", "b", 5432, "tcp").expect("add");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "POST /v1/sandboxes/demo/mesh/links HTTP/1.1"
    );
    sandbox.mesh_remove("a", "b", 5432, "tcp").expect("remove");
    assert_eq!(
        request_line(&requests.recv().expect("request")),
        "DELETE /v1/sandboxes/demo/mesh/links?from=a&to=b&port=5432&protocol=tcp HTTP/1.1"
    );
}
