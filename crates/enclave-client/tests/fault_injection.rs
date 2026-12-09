//! Fault injection against the scripted mock daemon.
//!
//! The client must survive hostile servers: truncated frames, duplicated
//! events, resets mid-body, and silent closes must surface as errors, never
//! hangs or panics. No privileges needed; testd serves in-process.

use std::time::Duration;

use enclave_client::{Client, ClientConfig};
use enclave_protocol::frame::FrameType;

fn serve(scenario: serde_json::Value) -> (std::path::PathBuf, std::thread::JoinHandle<()>) {
    let dir = std::env::temp_dir().join(format!("enclave-fault-{}", uuid_simple()));
    std::fs::create_dir_all(&dir).expect("fixture dir");
    let socket = dir.join("testd.sock");
    let scenario: enclave_testd::Scenario =
        serde_json::from_value(scenario).expect("scenario parses");
    let socket_clone = socket.clone();
    let handle =
        std::thread::spawn(move || enclave_testd::serve(&socket_clone, scenario).expect("serve"));
    wait_for_socket(&socket);
    (dir, handle)
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("{}-{}", std::process::id(), nanos)
}

fn wait_for_socket(socket: &std::path::Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if socket.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("testd did not bind {}", socket.display());
}

fn client_for(socket: &std::path::Path) -> Client {
    let mut config = ClientConfig::new(socket);
    config.client_name = "fault-suite".to_string();
    config.read_timeout = Duration::from_secs(5);
    config.write_timeout = Duration::from_secs(5);
    Client::with_config(config)
}

fn scenario(routes: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "routes": routes })
}

#[test]
fn scripted_envelopes_and_errors_round_trip() {
    let (dir, _server) = serve(scenario(serde_json::json!([
        {"method": "GET", "path": "/v1/daemon", "body": {"version": "testd"}},
        {"method": "GET", "path": "/v1/boom", "status": 418,
         "error": {"code": "TEAPOT", "message": "short and stout"}},
    ])));
    let client = client_for(&dir.join("testd.sock"));
    let info: serde_json::Value = client.get("/v1/daemon").expect("scripted reply");
    assert_eq!(info["version"], "testd");
    let error = client.get("/v1/boom").expect_err("scripted error");
    assert!(error.to_string().contains("TEAPOT"), "{error:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn truncated_frames_surface_as_decode_errors() {
    let (dir, _server) = serve(scenario(serde_json::json!([
        {"method": "GET", "path_prefix": "/v1/sandboxes/",
         "frames": [
            {"type": "meta", "payload_b64": "e30="},
            {"type": "stdout", "payload_b64": "aGVsbG8="},
         ],
         "faults": {"truncate_frame_bytes": 3}},
    ])));
    let socket = dir.join("testd.sock");
    let client = client_for(&socket);
    let mut stream = client
        .stream_file("sb", "ws", "/x", false, 0)
        .expect("upgrade");
    let first = stream.read_frame().expect("first frame").expect("meta");
    assert_eq!(first.frame_type, FrameType::Meta);
    let cut = stream.read_frame();
    assert!(cut.is_err(), "truncated frame must fail decode: {cut:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn duplicated_events_are_both_delivered() {
    let (dir, _server) = serve(scenario(serde_json::json!([
        {"method": "GET", "path": "/v1/events",
         "sse_lines": [r#"{"seq":9,"type":"test"}"#],
         "faults": {"duplicate_last_frame": true}},
    ])));
    let client = client_for(&dir.join("testd.sock"));
    let mut stream = client.events(None).expect("event stream");
    let first = stream.next_event().expect("first").expect("event");
    let second = stream.next_event().expect("second").expect("event");
    assert_eq!(first["seq"], 9);
    assert_eq!(second["seq"], 9);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn resets_mid_body_fail_fast() {
    let (dir, _server) = serve(scenario(serde_json::json!([
        {"method": "GET", "path": "/v1/daemon",
         "body": {"version": "testd", "padding": "x".repeat(4096)},
         "faults": {"reset_after_bytes": 20}},
    ])));
    let client = client_for(&dir.join("testd.sock"));
    let error = client.get("/v1/daemon").expect_err("reset must fail");
    assert!(!error.to_string().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn silent_close_does_not_hang() {
    let (dir, _server) = serve(scenario(serde_json::json!([
        {"method": "GET", "path": "/v1/daemon", "faults": {"close_without_response": true}},
    ])));
    let client = client_for(&dir.join("testd.sock"));
    let started = std::time::Instant::now();
    let _ = client.get("/v1/daemon").expect_err("close must fail");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "client must not wait out the timeout on EOF"
    );
    let _ = std::fs::remove_dir_all(dir);
}
