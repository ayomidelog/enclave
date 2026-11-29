use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::frame::FrameType;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use crate::daemon::DaemonConfig;
use crate::workspace;

use super::{begin, send_error};

const FOLLOW_POLL: Duration = Duration::from_millis(150);

pub(super) fn run(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace_selector: &str,
) -> Result<(), ApiError> {
    let (workspace_metadata, secrets) =
        crate::workspace::stream_secrets(&config.state_dir, sandbox, workspace_selector).map_err(
            |error| {
                ApiError::new(
            ErrorCode::WorkspaceNotFound,
            format!("workspace {workspace_selector} in sandbox {sandbox} was not found: {error:#}"),
        )
            },
        )?;
    let follow = request
        .query
        .get("follow")
        .is_some_and(|value| value == "true");
    let tail = request
        .query
        .get("tail")
        .and_then(|value| value.parse::<usize>().ok());
    let mut offset = request
        .query
        .get("offset")
        .and_then(|value| value.parse::<u64>().ok());
    let mut stream_id = request.query.get("stream_id").cloned();
    let upgrade = begin(stream, operation_id)?;
    let writer = upgrade.writer();
    let flow = upgrade.flow();
    let mut scrubber =
        crate::workspace::RotatingScrubber::new(&config.state_dir, workspace_metadata, &secrets);
    let mut first = true;
    let mut complete = false;
    loop {
        if upgrade.cancelled() {
            break;
        }
        let result = workspace::workspace_logs(
            &config.state_dir,
            sandbox,
            workspace_selector,
            if first { tail } else { None },
            offset,
            stream_id.as_deref(),
        );
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                send_error(&writer, format!("{error:#}"));
                break;
            }
        };
        if first || result.reset {
            let _ = writer.send_json(
                FrameType::Meta,
                &json!({
                    "stream": "logs",
                    "offset": result.next_offset,
                    "stream_id": result.stream_id,
                    "reset": result.reset,
                }),
            );
        }
        let clean = scrubber.push(result.content.as_bytes());
        if !clean.is_empty() && writer.send_data(&flow, FrameType::Stdout, &clean).is_err() {
            break;
        }
        offset = Some(result.next_offset);
        stream_id = result.stream_id;
        first = false;
        if !follow {
            complete = true;
            break;
        }
        if result.has_more {
            continue;
        }
        upgrade.sleep(FOLLOW_POLL);
    }
    if complete {
        let tail = scrubber.finish();
        if !tail.is_empty() {
            let _ = writer.send_data(&flow, FrameType::Stdout, &tail);
        }
    }
    upgrade.finish(stream);
    Ok(())
}
