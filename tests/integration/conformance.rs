//! The language-neutral v1 conformance fixtures against a live daemon.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and the daemon socket"]
fn conformance_fixtures_pass_against_a_live_daemon() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-conformance");
    let socket_dir = state_dir("enclave-conformance-socket");
    prepare_cached_rootfs(&state, "bookworm");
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
        let mut variables = BTreeMap::new();
        match fixture_value.get("steps").and_then(Value::as_array) {
            Some(steps) => {
                for step in steps {
                    run_step(&socket, step, &mut variables, &fixture);
                }
            }
            None => run_step(&socket, &fixture_value, &mut variables, &fixture),
        }
    }

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn run_step(socket: &Path, step: &Value, variables: &mut BTreeMap<String, String>, fixture: &Path) {
    let request = substitute(step.get("request").expect("request"), variables);
    let (status, body) = send(socket, &request);
    let expect = step.get("expect").expect("expect");
    assert_eq!(
        status,
        expect["status"].as_u64().expect("status") as u16,
        "{} returned {body}",
        fixture.display()
    );
    if let Some(json) = expect.get("json").and_then(Value::as_object) {
        for (path, expected) in json {
            let expected = substitute(expected, variables);
            let actual = lookup(&body, path);
            assert_eq!(
                actual,
                Some(&expected),
                "{}: property {path} was {actual:?}, expected {expected}",
                fixture.display()
            );
        }
    }
    if let Some(contains) = expect.get("contains").and_then(Value::as_object) {
        for (path, expected) in contains {
            let value = lookup(&body, path).unwrap_or_else(|| {
                panic!("{}: contains path {path} was missing", fixture.display())
            });
            let expected = substitute(expected, variables);
            let expected = expected.as_str().expect("contains expectation");
            let found = match value {
                Value::Array(items) => items.iter().any(|item| item.to_string().contains(expected)),
                other => other.to_string().contains(expected),
            };
            assert!(
                found,
                "{}: {path} did not contain {expected:?}: {value}",
                fixture.display()
            );
        }
    }
    if let Some(capture) = step.get("capture").and_then(Value::as_object) {
        for (name, path) in capture {
            let path = path.as_str().expect("capture path");
            let value = lookup(&body, path).unwrap_or_else(|| {
                panic!("{}: capture path {path} was missing", fixture.display())
            });
            variables.insert(
                name.clone(),
                value
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| value.to_string()),
            );
        }
    }
}

fn substitute(value: &Value, variables: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(text) => {
            let mut text = text.clone();
            for (name, replacement) in variables {
                text = text.replace(&format!("{{{{{name}}}}}"), replacement);
            }
            Value::String(text)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| substitute(item, variables))
                .collect(),
        ),
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), substitute(value, variables)))
                .collect(),
        ),
        other => other.clone(),
    }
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
        current = if let Ok(index) = segment.parse::<usize>() {
            current.get(index)?
        } else {
            current.get(segment)?
        };
    }
    Some(current)
}
