use std::path::Path;
use std::time::Duration;

use anyhow::Result;
#[cfg(test)]
pub use serde_json::json;
use serde_json::Value;

pub use enclave_client::legacy::{
    is_daemon_unreachable, last_operation_id, JSON_ESCAPE_WORST_CASE,
    MAX_CAPTURED_OUTPUT_BYTES as MAX_HELPER_OUTPUT_BYTES,
};

const MAX_RESPONSE_BYTES: usize = 2 * MAX_HELPER_OUTPUT_BYTES * JSON_ESCAPE_WORST_CASE + 64 * 1024;
pub(crate) const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(300);
const DAEMON_RESPONSE_MARGIN: Duration = Duration::from_secs(30);

pub fn send_request(socket_path: &Path, action: &str, params: Value) -> Result<Value> {
    let _total = crate::perf::Timer::new("cli.total");
    let config = enclave_client::legacy::LegacyConfig::new(
        request_read_timeout(action, &params),
        CLIENT_IO_TIMEOUT,
    )
    .max_response_bytes(MAX_RESPONSE_BYTES);
    enclave_client::legacy::send_request(socket_path, action, params, &config)
}

fn request_read_timeout(action: &str, params: &Value) -> Duration {
    let background = params
        .get("background")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if action == "workspace.exec" && !background {
        crate::deadlines::helper_response()
            .get()
            .saturating_add(DAEMON_RESPONSE_MARGIN)
    } else {
        CLIENT_IO_TIMEOUT
    }
}

#[cfg(test)]
#[path = "../tests/src/client.rs"]
mod tests;
