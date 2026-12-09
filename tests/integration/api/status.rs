use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_streams_events_and_port_events() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-streams_events_and_port_events");
    ensure_app(&client);
    let mut events = UnixStream::connect(socket_dir.join("manager.sock")).expect("connect events");
    events
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("event timeout");
    events
        .write_all(
            b"GET /v1/events?since=0 HTTP/1.1\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n",
        )
        .expect("write event request");
    client
        .post("/v1/sandboxes/api-test/start", Some(&json!({})))
        .expect("start for events");
    let mut stream_text = String::new();
    let mut buffer = [0_u8; 4096];
    while !stream_text.contains("operation_phase") {
        let read = events.read(&mut buffer).expect("read event stream");
        if read == 0 {
            break;
        }
        stream_text.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    assert!(
        stream_text.contains("operation_started"),
        "event stream did not deliver operation events: {stream_text}"
    );
    assert!(
        stream_text.contains("event: operation_phase"),
        "event stream did not deliver an operation phase: {stream_text}"
    );
    assert!(
        stream_text.contains("event: operation_finished"),
        "event stream did not deliver the finish event: {stream_text}"
    );

    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/ports",
            Some(&json!({ "spec": "127.0.0.1:39876:3000/tcp" })),
        )
        .expect("publish port");
    read_event(&mut events, &mut stream_text, "port_published");
    client
        .request(
            Method::Delete,
            "/v1/sandboxes/api-test/workspaces/app/ports",
            Some(&json!({ "binding": "127.0.0.1:39876" })),
            None,
        )
        .expect("unpublish port");
    read_event(&mut events, &mut stream_text, "port_closed");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_reports_status_and_stats() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-reports_status_and_stats");
    ensure_app(&client);
    let status = client
        .get("/v1/sandboxes/api-test/workspaces/app/status")
        .expect("status");
    assert_eq!(status["status"], "running");
    assert_eq!(status["limits"]["memory_bytes"], 256 * 1024 * 1024);
    let sandbox_stats = client
        .get("/v1/sandboxes/api-test/stats")
        .expect("sandbox stats");
    assert!(sandbox_stats["count"].as_u64().unwrap_or(0) >= 1);
    assert!(sandbox_stats["items"]
        .as_array()
        .expect("sandbox stats items")
        .iter()
        .all(|item| item["sandbox_id"] == sandbox_id(&client).as_str()));
    let stats = client.get("/v1/stats").expect("daemon stats");
    assert!(stats["count"].as_u64().unwrap_or(0) >= 1);
    assert!(stats["items"].is_array());
    assert!(stats["items"]
        .as_array()
        .expect("stats items")
        .iter()
        .any(|item| item["name"] == "app"));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_serves_daemon_info_health_and_log_level() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-serves_daemon_info_health_and_log_level");
    ensure_app(&client);
    let info = client.get("/v1/daemon").expect("daemon info");
    assert_eq!(info["capabilities"]["health_detailed"], true);
    let level = client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "debug" })))
        .expect("set log level");
    assert_eq!(level["filter"], "debug");
    client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "info" })))
        .expect("restore log level");
    let health = client.get("/v1/health").expect("detailed health");
    assert!(health["checks"].is_array());
    assert_eq!(health["state"], "ready");
    assert!(health["wedge_detector"]["stalled"].is_boolean());
    assert_eq!(health["wedge_detector"]["progress_wedge"], false);
    assert!(health["last_progress_at"].is_string(), "{health}");
    for name in ["reconciler", "cgroup_slice", "worker_pool"] {
        assert!(
            health["checks"]
                .as_array()
                .is_some_and(|checks| checks.iter().any(|check| check["name"] == name)),
            "missing health check {name}: {health}"
        );
    }
    let pool = health["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "worker_pool"))
        .expect("worker_pool check");
    for class in ["control", "transfer", "exec"] {
        assert!(health["queues"][class]["depth"].is_u64());
        assert!(health["queues"][class]["capacity"]
            .as_u64()
            .is_some_and(|capacity| capacity > 0));
        assert!(health["queues"][class].get("oldest_ms").is_some());
        assert!(pool["classes"][class]["depth"].is_u64());
    }
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
