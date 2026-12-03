//! Replay conformance/v1/*.json against a live daemon through this SDK.
//!
//! Request and event steps use raw HTTP so the fixture headers are replayed
//! exactly; the frame step goes through `Client::exec_stream`.

use std::collections::BTreeMap;
use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::frame::FrameType;
use serde_json::Value;

fn main() {
    let socket = socket_arg();
    let root = fixtures_root();
    let mut entries = std::fs::read_dir(&root)
        .unwrap_or_else(|error| exit(&format!("read {}: {error}", root.display())))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    entries.sort();

    let mut failures = 0;
    for fixture in entries {
        let name = fixture
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("?")
            .to_string();
        let run = (|| -> Result<(), String> {
            let raw = std::fs::read(&fixture).map_err(|error| error.to_string())?;
            let fixture_value: Value =
                serde_json::from_slice(&raw).map_err(|error| error.to_string())?;
            let mut variables = BTreeMap::new();
            match fixture_value.get("steps").and_then(Value::as_array) {
                Some(steps) => {
                    for step in steps {
                        run_step(&socket, step, &mut variables)?;
                    }
                }
                None => run_step(&socket, &fixture_value, &mut variables)?,
            }
            Ok(())
        })();
        match run {
            Ok(()) => println!("ok {name}"),
            Err(message) => {
                failures += 1;
                eprintln!("FAIL {name}: {message}");
            }
        }
    }
    if failures > 0 {
        std::process::exit(1);
    }
}

fn socket_arg() -> PathBuf {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--socket" {
            if let Some(socket) = args.next() {
                return PathBuf::from(socket);
            }
        }
    }
    exit("usage: conformance --socket <manager.sock>");
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("conformance")
        .join("v1")
}

fn exit(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2);
}

fn run_step(
    socket: &Path,
    step: &Value,
    variables: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    if let Some(events) = step.get("events") {
        return run_event_step(socket, events, variables);
    }
    if let Some(frames) = step.get("frames") {
        return run_frame_step(socket, frames);
    }
    let request = substitute(step.get("request").ok_or("step has no request")?, variables);
    let (status, body) = send(socket, &request)?;
    let expect = step.get("expect").ok_or("step has no expect")?;
    let want = expect["status"].as_u64().ok_or("expect has no status")? as u16;
    if status != want {
        return Err(format!("status {status}, expected {want}: {body}"));
    }
    if let Some(json) = expect.get("json").and_then(Value::as_object) {
        for (path, wanted) in json {
            let wanted = substitute(wanted, variables);
            let actual = lookup(&body, path);
            if actual != Some(&wanted) {
                return Err(format!("{path} was {actual:?}, expected {wanted}"));
            }
        }
    }
    if let Some(contains) = expect.get("contains").and_then(Value::as_object) {
        for (path, wanted) in contains {
            let value = lookup(&body, path).ok_or(format!("contains path {path} was missing"))?;
            let wanted = substitute(wanted, variables);
            let wanted = wanted.as_str().ok_or("contains expectation")?;
            let text = match value {
                Value::Array(items) => items
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"),
                other => other.to_string(),
            };
            if !text.contains(wanted) {
                return Err(format!("{path} did not contain {wanted:?}"));
            }
        }
    }
    if let Some(capture) = step.get("capture").and_then(Value::as_object) {
        for (name, path) in capture {
            let path = path.as_str().ok_or("capture path")?;
            let value = lookup(&body, path).ok_or(format!("capture path {path} was missing"))?;
            variables.insert(
                name.clone(),
                value
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| value.to_string()),
            );
        }
    }
    Ok(())
}

fn run_event_step(
    socket: &Path,
    events: &Value,
    variables: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let path = events["path"].as_str().ok_or("events path")?;
    let timeout = Duration::from_millis(events["timeout_ms"].as_u64().unwrap_or(10_000));
    let deadline = Instant::now() + timeout;
    let mut stream = UnixStream::connect(socket).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|error| error.to_string())?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    if let Some(trigger) = events.get("trigger") {
        run_step(socket, trigger, variables)?;
    }
    let expected = events["expect"]
        .as_array()
        .ok_or("event expectations")?
        .iter()
        .map(|value| {
            substitute(value, variables)
                .as_str()
                .ok_or("event marker")
                .map(str::to_string)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut text = String::new();
    let mut buffer = [0_u8; 4096];
    loop {
        if expected.iter().all(|marker| text.contains(marker)) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("event stream did not contain {expected:?}: {text}"));
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => text.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    for marker in &expected {
        if !text.contains(marker) {
            return Err(format!("event stream did not contain {marker:?}: {text}"));
        }
    }
    Ok(())
}

fn run_frame_step(socket: &Path, frames: &Value) -> Result<(), String> {
    let client = Client::new(socket);
    let sandbox = frames["sandbox"].as_str().ok_or("frames sandbox")?;
    let workspace = frames["workspace"].as_str().ok_or("frames workspace")?;
    let argv = frames["argv"]
        .as_array()
        .ok_or("frames argv")?
        .iter()
        .map(|value| value.as_str().ok_or("argv entry").map(str::to_string))
        .collect::<Result<Vec<_>, _>>()?;
    let options = enclave_client::ExecStreamOptions {
        cwd: frames
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or("/home")
            .to_string(),
        pty: frames.get("pty").and_then(Value::as_bool).unwrap_or(false),
        rows: fixture_u16(frames, "rows", 24),
        cols: fixture_u16(frames, "cols", 80),
    };
    let stdin = frames
        .get("stdin")
        .and_then(Value::as_str)
        .map(str::to_string);
    let timeout = Duration::from_millis(frames["timeout_ms"].as_u64().unwrap_or(10_000));
    let (send, recv) = std::sync::mpsc::channel();
    let sandbox = sandbox.to_string();
    let workspace = workspace.to_string();
    std::thread::spawn(move || {
        let outcome = collect_frames(&client, &sandbox, &workspace, &argv, options, stdin);
        let _ = send.send(outcome);
    });
    let (stdout, stderr, exit) = recv.recv_timeout(timeout).map_err(|_| {
        format!(
            "frame stream produced no exit within {} ms",
            timeout.as_millis()
        )
    })??;
    let expected_exit = frames["expect_exit"].as_i64().unwrap_or(0);
    if exit["exit_code"].as_i64() != Some(expected_exit) {
        return Err(format!("exit {exit}, expected {expected_exit}"));
    }
    if let Some(expected) = frames.get("expect_stdout").and_then(Value::as_str) {
        let stdout = String::from_utf8_lossy(&stdout);
        if !stdout.contains(expected) {
            return Err(format!("stdout did not contain {expected:?}: {stdout}"));
        }
    }
    if let Some(expected) = frames.get("expect_stderr").and_then(Value::as_str) {
        let stderr = String::from_utf8_lossy(&stderr);
        if !stderr.contains(expected) {
            return Err(format!("stderr did not contain {expected:?}: {stderr}"));
        }
    }
    Ok(())
}

fn fixture_u16(frames: &Value, name: &str, fallback: u16) -> u16 {
    frames
        .get(name)
        .and_then(Value::as_u64)
        .unwrap_or(fallback as u64)
        .min(u16::MAX as u64) as u16
}

fn collect_frames(
    client: &Client,
    sandbox: &str,
    workspace: &str,
    argv: &[String],
    options: enclave_client::ExecStreamOptions,
    stdin: Option<String>,
) -> Result<(Vec<u8>, Vec<u8>, Value), String> {
    let mut stream = client
        .exec_stream_with_options(sandbox, workspace, argv, options)
        .map_err(|error| error.to_string())?;
    if let Some(stdin) = stdin {
        stream
            .write_stdin(stdin.as_bytes())
            .and_then(|()| stream.close_stdin())
            .map_err(|error| error.to_string())?;
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = loop {
        let frame = stream
            .read_frame()
            .map_err(|error| error.to_string())?
            .ok_or("stream closed before exit")?;
        match frame.frame_type {
            FrameType::Stdout => stdout.extend_from_slice(&frame.payload),
            FrameType::Stderr => stderr.extend_from_slice(&frame.payload),
            FrameType::Exit => {
                break serde_json::from_slice::<Value>(&frame.payload)
                    .map_err(|error| error.to_string())?
            }
            FrameType::Error => {
                return Err(format!(
                    "frame error: {}",
                    String::from_utf8_lossy(&frame.payload)
                ))
            }
            _ => {}
        }
    };
    Ok((stdout, stderr, exit))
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

fn send(socket: &Path, request: &Value) -> Result<(u16, Value), String> {
    let mut stream = UnixStream::connect(socket).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| error.to_string())?;
    let method = request["method"].as_str().ok_or("method")?;
    let path = request["path"].as_str().ok_or("path")?;
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: enclave\r\n");
    if let Some(headers) = request["headers"].as_object() {
        for (name, value) in headers {
            raw.push_str(&format!(
                "{name}: {}\r\n",
                value.as_str().unwrap_or_default()
            ));
        }
    }
    let body = if request.get("body").is_some_and(|value| !value.is_null()) {
        request["body"].to_string()
    } else {
        String::new()
    };
    raw.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    raw.push_str(&body);
    stream
        .write_all(raw.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| error.to_string())?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("response had no headers")?;
    let headers = String::from_utf8_lossy(&response[..split]);
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .ok_or("response had no status")?;
    let raw = &response[split + 4..];
    let body = if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(raw).map_err(|error| error.to_string())?
    };
    Ok((status, body))
}

fn lookup<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('.') {
        current = match current {
            Value::Object(_) => current.get(segment)?,
            Value::Array(_) => current.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}
