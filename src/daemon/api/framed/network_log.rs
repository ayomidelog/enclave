use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::frame::FrameType;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use crate::daemon::DaemonConfig;

use super::begin;

const FOLLOW_POLL: Duration = Duration::from_millis(150);
const POLL_LIMIT: usize = 500;

/// Stream decision records as JSON frames: the backlog since
/// `since_seq` first (oldest first), then new arrivals while the
/// client stays connected. `verdict` and `name` filter like the
/// buffered read. Both log routes upgrade here on `?follow=true`.
pub(super) fn run(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> Result<(), ApiError> {
    if let (Some(sandbox), Some(workspace)) = (sandbox, workspace) {
        crate::workspace::workspace_metadata(&config.state_dir, sandbox, workspace).map_err(
            |error| {
                ApiError::new(
                    ErrorCode::WorkspaceNotFound,
                    format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
                )
            },
        )?;
    }
    let verdict = request
        .query
        .get("verdict")
        .map(String::as_str)
        .map(|raw| {
            crate::network::decision_log::parse_verdict(raw)
                .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))
        })
        .transpose()?;
    let name = request.query.get("name").map(String::as_str);
    let mut since_seq = request
        .query
        .get("since_seq")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let upgrade = begin(stream, operation_id)?;
    let writer = upgrade.writer();
    let flow = upgrade.flow();
    let _ = writer.send_json(
        FrameType::Meta,
        &json!({ "stream": "network_log", "since_seq": since_seq }),
    );
    loop {
        if upgrade.cancelled() {
            break;
        }
        // Ascending pages from the cursor: a newest-window read would
        // skip any backlog older than the window when a burst exceeds it.
        let entries = crate::network::decision_log::read_after(
            &config.state_dir,
            sandbox,
            workspace,
            verdict,
            since_seq,
            POLL_LIMIT,
        );
        for entry in &entries {
            if upgrade.cancelled() {
                break;
            }
            since_seq = since_seq.max(entry.seq.unwrap_or(0));
            if name.is_none_or(|pattern| {
                crate::network::decision_log::matches_name(entry.name.as_deref(), pattern)
            }) {
                let line = serde_json::to_vec(entry).unwrap_or_default();
                if writer.send_data(&flow, FrameType::Stdout, &line).is_err() {
                    break;
                }
            }
        }
        upgrade.sleep(FOLLOW_POLL);
    }
    upgrade.finish(stream);
    Ok(())
}
