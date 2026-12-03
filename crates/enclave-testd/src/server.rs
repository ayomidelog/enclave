//! The serving loop: one thread per connection off a Unix socket.

use std::io::{BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::Context;
use enclave_protocol::exec_stream::{CONTENT_TYPE, UPGRADE_PROTOCOL};
use enclave_protocol::frame::{Frame, FrameType};
use enclave_protocol::http::{HttpRequest, HttpResponse};
use enclave_protocol::version::PROTOCOL_VERSION;
use enclave_protocol::Envelope;

use crate::scenario::{Route, Scenario};

pub fn serve(socket_path: &std::path::Path, scenario: Scenario) -> anyhow::Result<()> {
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    let scenario = Arc::new(scenario);
    let requests = Arc::new(AtomicU64::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        let scenario = scenario.clone();
        let requests = requests.clone();
        std::thread::spawn(move || {
            let count = requests.fetch_add(1, Ordering::SeqCst) + 1;
            if let Err(error) = handle(stream, &scenario) {
                eprintln!("testd: connection failed: {error:#}");
            }
            if scenario
                .exit_after_requests
                .is_some_and(|limit| count >= limit)
            {
                std::process::exit(0);
            }
        });
    }
    Ok(())
}

fn handle(stream: UnixStream, scenario: &Scenario) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    loop {
        let request = match HttpRequest::parse(&mut reader, 1024 * 1024, 64 * 1024 * 1024) {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(_) => return Ok(()),
        };
        let Some(route) = scenario.route_for(request.method.as_str(), &request.path) else {
            let body = envelope_error("NOT_FOUND", "no testd route matched");
            HttpResponse::json(scenario.default_status, body).write_to(&mut writer)?;
            writer.flush()?;
            continue;
        };
        if route.faults.latency_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(route.faults.latency_ms));
        }
        if route.faults.close_without_response {
            return Ok(());
        }
        if let Some(frames) = route.frames.as_ref() {
            serve_frames(&mut writer, route, frames)?;
            drain_close(&mut writer);
            return Ok(());
        } else if let Some(lines) = route.sse_lines.as_ref() {
            serve_sse(&mut writer, route, lines)?;
            drain_close(&mut writer);
            return Ok(());
        } else {
            let body = if let Some(error) = route.error.as_ref() {
                envelope_error(&error.code, &error.message)
            } else {
                envelope_ok(&route.body)
            };
            let body = match route.faults.reset_after_bytes {
                Some(cut) if cut < body.len() => {
                    HttpResponse::json(route.status, body[..cut].to_vec()).write_to(&mut writer)?;
                    writer.flush()?;
                    return Ok(());
                }
                _ => body,
            };
            HttpResponse::json(route.status, body).write_to(&mut writer)?;
            writer.flush()?;
        }
        if !request_keep_alive(&request) {
            return Ok(());
        }
    }
}

fn serve_frames(
    writer: &mut UnixStream,
    route: &Route,
    frames: &[crate::scenario::ScriptFrame],
) -> anyhow::Result<()> {
    write!(
        writer,
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: {UPGRADE_PROTOCOL}\r\n\
         Connection: Upgrade\r\n\
         Content-Type: {CONTENT_TYPE}\r\n\
         Enclave-Protocol: {PROTOCOL_VERSION}\r\n\
         Enclave-Operation-Id: testd-op\r\n\
         \r\n"
    )?;
    writer.flush()?;
    let mut encoded: Vec<(FrameType, Vec<u8>)> = Vec::new();
    for frame in frames {
        let frame_type = parse_frame_type(&frame.frame_type)?;
        let payload = if frame.payload_b64.is_empty() {
            Vec::new()
        } else {
            base64_decode(&frame.payload_b64)?
        };
        encoded.push((frame_type, payload));
    }
    if route.faults.duplicate_last_frame {
        if let Some(last) = encoded.last().cloned() {
            encoded.push(last);
        }
    }
    for (index, (frame_type, payload)) in encoded.iter().enumerate() {
        if route.faults.frame_gap_ms > 0 && index > 0 {
            std::thread::sleep(std::time::Duration::from_millis(route.faults.frame_gap_ms));
        }
        let last = index + 1 == encoded.len();
        if last {
            if let Some(cut) = route.faults.truncate_frame_bytes {
                let mut buffer = Vec::new();
                Frame::new(*frame_type, payload.clone()).encode(&mut buffer)?;
                writer.write_all(&buffer[..cut.min(buffer.len())])?;
                writer.flush()?;
                return Ok(());
            }
        }
        Frame::new(*frame_type, payload.clone()).encode(&mut *writer)?;
        writer.flush()?;
    }
    Ok(())
}

fn serve_sse(writer: &mut UnixStream, route: &Route, lines: &[String]) -> anyhow::Result<()> {
    write!(
        writer,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
    )?;
    writer.flush()?;
    let mut lines = lines.to_vec();
    if route.faults.duplicate_last_frame {
        if let Some(last) = lines.last().cloned() {
            lines.push(last);
        }
    }
    for (index, line) in lines.iter().enumerate() {
        if route.faults.frame_gap_ms > 0 && index > 0 {
            std::thread::sleep(std::time::Duration::from_millis(route.faults.frame_gap_ms));
        }
        write!(writer, "data: {line}\n\n")?;
        writer.flush()?;
    }
    Ok(())
}

fn parse_frame_type(name: &str) -> anyhow::Result<FrameType> {
    match name.to_ascii_lowercase().as_str() {
        "stdout" => Ok(FrameType::Stdout),
        "stderr" => Ok(FrameType::Stderr),
        "stdin" => Ok(FrameType::Stdin),
        "exit" => Ok(FrameType::Exit),
        "error" => Ok(FrameType::Error),
        "control" => Ok(FrameType::Control),
        "ping" => Ok(FrameType::Ping),
        "event" => Ok(FrameType::Event),
        "window" => Ok(FrameType::Window),
        "meta" => Ok(FrameType::Meta),
        other => anyhow::bail!("unknown frame type '{other}'"),
    }
}

fn base64_decode(raw: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .context("decode frame payload")
}

fn envelope_ok(data: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&Envelope::success("testd-op", data)).unwrap_or_default()
}

fn envelope_error(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema_version": PROTOCOL_VERSION,
        "ok": false,
        "operation_id": "testd-op",
        "error": { "code": code, "message": message, "retryable": false },
    }))
    .unwrap_or_default()
}

/// Half-close so the client reads every byte, then wait for its close.
///
/// Dropping the socket with unread data in flight resets the connection and
/// the client reports the tail of the stream as an error.
fn drain_close(writer: &mut UnixStream) {
    use std::io::Read;
    let _ = writer.shutdown(std::net::Shutdown::Write);
    let _ = writer.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut sink = [0u8; 1024];
    while let Ok(read) = writer.read(&mut sink) {
        if read == 0 {
            break;
        }
    }
}

fn request_keep_alive(request: &HttpRequest) -> bool {
    request
        .header("connection")
        .is_some_and(|value| value.eq_ignore_ascii_case("keep-alive"))
}
