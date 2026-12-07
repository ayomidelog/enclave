//! The v1 HTTP control API against a live daemon.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use enclave::auth::{AuthManager, TokenScope};
use enclave_client::Client;
use enclave_protocol::http::Method;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

mod audit;
mod cli;
mod exec;
mod files;
mod leases;
mod lifecycle;
mod network;
mod ops;
mod provision;
mod status;
mod support;

pub(super) use support::{boot, ensure_app, read_event, sandbox_id, write_api_file};
