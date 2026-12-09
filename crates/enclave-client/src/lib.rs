//! Rust client for the Enclave v1 control API.
//!
//! [`Client`] speaks HTTP over the daemon Unix socket (or TLS); the
//! typed handles in [`resources`] wrap one resource each. Requests and
//! responses stay as JSON values; paths, methods, and idempotency
//! live here instead of at every call site.

pub mod connection_file;
mod error;
pub mod exec_stream;
mod flow;
pub mod lease;
pub mod resources;
pub mod ssh;
pub mod stream;
pub mod testing;
mod tls;

pub use connection_file::{parse_connection_file, read_connection_file, ConnectionFile};
pub use error::ClientError;
pub use exec_stream::{ExecStream, ExecStreamOptions};
pub use lease::BoundLease;
pub use resources::with_retry;
pub use resources::{
    CloneOptions, EventStream, Leases, Operations, Projects, Sandbox, Snapshots, Templates,
    UsageHistoryOptions, Workspace, WorkspaceFiles,
};
pub use stream::{FrameStream, SnapshotUploadTarget};
pub use tls::TlsOptions;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use enclave_protocol::envelope::Envelope;
use enclave_protocol::http::Method;
use enclave_protocol::version::{
    CLIENT_HEADER, IDEMPOTENCY_HEADER, PROJECT_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION,
};
use serde_json::Value;

mod client;
mod config;
mod files;
mod plumbing;
mod request;
mod support;

pub use client::{new_idempotency_key, Client};
pub use config::ClientConfig;
pub(crate) use request::{api_error, encode, envelope_data, read_response, RawResponse};
pub use support::{is_daemon_unreachable, last_operation_id};
pub(crate) use support::{note_operation_id, verify_socket};

thread_local! {
    static LAST_OPERATION_ID: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests;
