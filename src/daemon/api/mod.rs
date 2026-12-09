mod audit;
mod auth;
mod background;
mod ensure;
mod error;
mod exec_stream;
mod files;
mod frame_stream;
mod framed;
mod front;
mod handlers;
mod idempotency;

pub(super) fn prune_idempotency(state_dir: &Path) -> Result<usize, std::io::Error> {
    idempotency::prune_expired(state_dir)
}
mod leases;
mod mesh;
mod metrics;
mod network;
mod operations;
mod processes;
mod project;
mod project_shutdown;
mod projects;
mod response;
mod routes;
mod stats;
mod stream;

use std::path::Path;

use anyhow::Result;

pub(super) use front::handle_http;
