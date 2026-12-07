//! The CLI's action vocabulary spoken over the v1 HTTP API.
//!
//! Every command sends a named action with JSON params; this module is the one
//! place that turns an action into an HTTP request and the envelope data back
//! into the shape the command expects. Most actions pass their params through
//! untouched and take the data as-is, because the HTTP handlers call the same
//! dispatch the old transport did. The exceptions are marked inline:
//!
//! - identity moves into the URL path (kept in the body too, which dispatch
//!   ignores);
//! - list filters the HTTP layer expresses as query strings;
//! - responses the HTTP layer wraps or re-encodes (clone, exec, ping) are
//!   converted back so commands observe exactly what they did before.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

/// An HTTP request for one action call.
pub(crate) struct HttpCall {
    pub method: enclave_protocol::http::Method,
    pub path: String,
    pub body: Option<Value>,
}

/// How the envelope data becomes the action result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Adapt {
    /// The data already is the result.
    Identity,
    /// `{"status": "pong"}` on any success; liveness is the answer.
    Ping,
    /// Unwrap the single-key envelope object the handler adds.
    Unwrap(&'static str),
    /// Rebuild the exec result struct from the base64 HTTP shape, or the
    /// background `{job_id, status, pid}` report when the call was background.
    Exec,
    /// Keep only the named job from a job list.
    JobFilter,
}

mod adapt;
mod call;
mod route;
mod workspace;

pub(crate) use adapt::adapt_response;
pub(super) use call::{
    action_post, delete, delete_with, diff_query, get, join_query, optional_sandbox, post, put,
    query, required, sandbox_of, segment, workspace_of,
};
pub(crate) use route::route_action;
pub(super) use workspace::route_workspace_action;

#[cfg(test)]
#[path = "../../tests/src/client_actions.rs"]
mod tests;
