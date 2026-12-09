use std::path::Path;
use std::time::Duration;

use anyhow::Result;
#[cfg(test)]
pub use serde_json::json;
use serde_json::Value;

pub use enclave_client::{is_daemon_unreachable, last_operation_id};

pub(crate) const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(300);
const DAEMON_RESPONSE_MARGIN: Duration = Duration::from_secs(30);

/// Send one action call to the daemon over the v1 HTTP API.
///
/// Actions keep their names and params so commands read unchanged; the
/// mapping to requests lives in [`crate::client_actions`].
pub fn send_request(socket_path: &Path, action: &str, params: Value) -> Result<Value> {
    let _total = crate::perf::Timer::new("cli.total");
    let (call, adapt) = crate::client_actions::route_action(action, &params)?;
    let mut config = enclave_client::ClientConfig::new(socket_path.to_path_buf());
    config.read_timeout = request_read_timeout(action, &params);
    config.write_timeout = CLIENT_IO_TIMEOUT;
    config.client_name = format!("enclave/{}", env!("CARGO_PKG_VERSION"));
    let client = enclave_client::Client::with_config(config);
    let key = enclave_client::new_idempotency_key();
    let data = client
        .request(call.method, &call.path, call.body.as_ref(), Some(&key))
        .map_err(anyhow::Error::new)?;
    crate::client_actions::adapt_response(action, adapt, &params, data)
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
