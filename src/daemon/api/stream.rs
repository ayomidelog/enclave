use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{Event, EventType};

use super::super::events::{Batch, EventBroker};

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

pub(super) fn stream(
    stream: &mut UnixStream,
    request: &HttpRequest,
    broker: &EventBroker,
) -> std::io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
    )?;
    stream.flush()?;

    let mut cursor = request
        .query_u64("since")
        .unwrap_or_else(|| broker.latest_seq());
    loop {
        let batch = broker.wait_after(cursor, KEEPALIVE_INTERVAL);
        if batch.events.is_empty() {
            stream.write_all(b": keep-alive\n\n")?;
            stream.flush()?;
            continue;
        }
        let next = send_batch(stream, request, batch, cursor);
        match next {
            Ok(seq) => {
                cursor = seq;
                stream.flush()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn send_batch(
    stream: &mut UnixStream,
    request: &HttpRequest,
    batch: Batch,
    cursor: u64,
) -> std::io::Result<u64> {
    let mut next = cursor;
    if let Some(first) = batch.gap_from {
        write_event(
            stream,
            &Event {
                seq: first.saturating_sub(1),
                event_type: EventType::StreamGap,
                at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                project: crate::project::current(),
                sandbox: None,
                workspace: None,
                operation_id: None,
                data: serde_json::json!({ "first_available_seq": first }),
            },
        )?;
        next = first.saturating_sub(1);
    }
    for event in batch.events {
        next = event.seq;
        if !matches_filter(request, &event) {
            continue;
        }
        write_event(stream, &event)?;
    }
    Ok(next)
}

fn matches_filter(request: &HttpRequest, event: &Event) -> bool {
    if event.project != crate::project::current() {
        return false;
    }
    let field = |name: &str| request.query.get(name);
    if let Some(sandbox) = field("sandbox") {
        if event.sandbox.as_deref() != Some(sandbox.as_str()) {
            return false;
        }
    }
    if let Some(workspace) = field("workspace") {
        if event.workspace.as_deref() != Some(workspace.as_str()) {
            return false;
        }
    }
    if let Some(kind) = field("type") {
        let wire = serde_json::to_value(event.event_type)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_default();
        if wire != *kind {
            return false;
        }
    }
    true
}

fn write_event(stream: &mut UnixStream, event: &Event) -> std::io::Result<()> {
    let kind = serde_json::to_value(event.event_type)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "event".to_string());
    let data = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_string());
    write!(
        stream,
        "id: {}\nevent: {}\ndata: {}\n\n",
        event.seq, kind, data
    )
}
