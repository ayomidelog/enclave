use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::frame::FrameType;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};

use crate::daemon::services::DaemonServices;
use crate::daemon::DaemonConfig;
use crate::workspace;

use super::{begin, send_error};

pub(super) fn run(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    services: &DaemonServices,
    operation_id: &str,
    sandbox: &str,
    workspace_selector: &str,
) -> Result<(), ApiError> {
    let interval_ms = request
        .query
        .get("interval_ms")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1000)
        .clamp(100, 60_000);
    workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector).map_err(
        |error| {
            ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!(
                    "workspace {workspace_selector} in sandbox {sandbox} was not found: {error:#}"
                ),
            )
        },
    )?;
    let upgrade = begin(stream, operation_id)?;
    let writer = upgrade.writer();
    let flow = upgrade.flow();
    let _ = writer.send_json(
        FrameType::Meta,
        &serde_json::json!({
            "stream": "stats",
            "interval_ms": interval_ms,
        }),
    );
    loop {
        if upgrade.cancelled() {
            break;
        }
        match workspace::workspace_stats(
            &config.state_dir,
            sandbox,
            workspace_selector,
            &services.activity,
            services.policy.idle_stop_after_secs,
        ) {
            Ok(report) => {
                let payload = match serde_json::to_vec(&report) {
                    Ok(payload) => payload,
                    Err(error) => {
                        send_error(&writer, format!("stats serialization failed: {error}"));
                        break;
                    }
                };
                if writer.send_data(&flow, FrameType::Event, &payload).is_err() {
                    break;
                }
            }
            Err(error) => {
                send_error(&writer, format!("{error:#}"));
                break;
            }
        }
        upgrade.sleep(Duration::from_millis(interval_ms));
    }
    upgrade.finish(stream);
    Ok(())
}
