//! The language-neutral v1 conformance fixtures against a live daemon.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::support::{root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and the daemon socket"]
fn conformance_fixtures_pass_against_a_live_daemon() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-conformance");
    let socket_dir = state_dir("enclave-conformance-socket");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");

    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/v1");
    let mut fixtures = std::fs::read_dir(&fixtures_dir)
        .expect("read conformance fixtures")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    fixtures.sort();

    for fixture in fixtures {
        let fixture_value: Value =
            serde_json::from_slice(&std::fs::read(&fixture).expect("read fixture"))
                .expect("parse fixture");
        let request = &fixture_value["request"];
        let (status, body) = send(&socket, request);
        assert_eq!(
            status,
            fixture_value["expect"]["status"].as_u64().expect("status") as u16,
            "{} returned {body}",
            fixture.display()
        );
        for (path, expected) in fixture_value["expect"]["json"]
            .as_object()
            .expect("json expectations")
        {
            let actual = lookup(&body, path);
            assert_eq!(
                actual,
                Some(expected),
                "{}: property {path} was {actual:?}, expected {expected}",
                fixture.display()
            );
        }
    }

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn send(socket: &Path, request: &Value) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).expect("connect daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let method = request["method"].as_str().expect("method");
    let path = request["path"].as_str().expect("path");
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: enclave\r\n");
    if let Some(headers) = request["headers"].as_object() {
        for (name, value) in headers {
            raw.push_str(&format!(
                "{name}: {}\r\n",
                value.as_str().unwrap_or_default()
            ));
        }
    }
    let body = request["body"].to_string();
    let body = if request.get("body").is_some_and(|value| !value.is_null()) {
        &body
    } else {
        ""
    };
    raw.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).expect("write request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response headers");
    let headers = String::from_utf8_lossy(&response[..split]);
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .expect("response status");
    let body = serde_json::from_slice(&response[split + 4..]).expect("response JSON");
    (status, body)
}

fn lookup<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}
