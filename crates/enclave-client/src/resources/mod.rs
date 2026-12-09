//! Typed handles over the v1 control API.
//!
//! The handles borrow nothing: each owns a cloned [`Client`], which is only
//! configuration, so they can be passed around freely. Requests and responses
//! stay as JSON values, matching the transport layer, while paths, methods,
//! and idempotency are built once here instead of at every call site.

use serde_json::Value;

use crate::error::ClientError;
use crate::Client;

mod client;
mod clones;
mod events;
mod files;
mod leases;
mod operations;
mod projects;
mod retry;
mod sandbox;
mod snapshots;
mod templates;
mod workspace;

pub use clones::CloneOptions;
pub use events::EventStream;
pub use files::WorkspaceFiles;
pub use leases::Leases;
pub use operations::Operations;
pub use projects::{Projects, UsageHistoryOptions};
#[cfg(test)]
pub(super) use retry::backoff_ms;
pub use retry::with_retry;
pub use sandbox::Sandbox;
pub use snapshots::Snapshots;
pub use templates::Templates;
pub use workspace::Workspace;

fn segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn mutating(
    client: &Client,
    method: enclave_protocol::http::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ClientError> {
    let key = crate::new_idempotency_key();
    client.request(method, path, body, Some(key.as_str()))
}

fn mutating_with_key(
    client: &Client,
    method: enclave_protocol::http::Method,
    path: &str,
    body: Option<&Value>,
    key: Option<&str>,
) -> Result<Value, ClientError> {
    match key {
        Some(key) => client.request(method, path, body, Some(key)),
        None => mutating(client, method, path, body),
    }
}

fn split_key(spec: &Value) -> (Value, Option<String>) {
    let mut body = spec.clone();
    let key = body
        .as_object_mut()
        .and_then(|object| object.remove("idempotency_key"))
        .and_then(|key| key.as_str().map(str::to_string));
    (body, key)
}

#[cfg(test)]
mod tests;
