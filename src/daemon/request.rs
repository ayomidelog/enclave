//! Handling one client request.
//!
//! A request is one operation: it gets an operation id, is registered so shutdown
//! can name it, is rate limited and authorized, is dispatched, and is answered.
//! The id is what ties the response, the logs, and the lifecycle journal to the
//! same operation.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

use crate::audit::NewEntry;
use crate::error::ErrorCode;
use crate::metrics;
use crate::operation;
use crate::policy;
use crate::protocol::{Request, Response};

use super::services;
use super::{dispatch, DaemonConfig};

use super::{RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW};

const MAX_REQUEST_BYTES: usize = 64 * 1024;

pub(super) fn handle_client(
    mut stream: UnixStream,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &services::DaemonServices,
    peer_uid_override: Option<u32>,
    connection: u64,
) -> Result<()> {
    crate::perf::record_request();
    operation::set_peer(None);
    operation::set_connection(Some(connection));
    let request_raw = match read_request_line(&stream) {
        Ok(Some(request_raw)) => request_raw,
        Ok(None) => return Ok(()),
        Err(err) => {
            // The request never parsed, so it has no id of its own. A fresh one
            // still lets the caller find the failure in the logs.
            let response = Response::err_code(
                ErrorCode::InvalidRequest,
                err.to_string(),
                operation::new_id(),
            );
            write_response(&mut stream, &response)?;
            return Ok(());
        }
    };

    if is_http_request(&request_raw) {
        let peer_uid = match peer_uid_override {
            Some(uid) => uid,
            None => {
                let (uid, gid, pid) =
                    super::request::peer_creds(&stream).context("failed to resolve peer uid")?;
                operation::set_peer(Some((gid, pid)));
                uid
            }
        };
        return super::api::handle_http(
            &mut stream,
            request_raw,
            config,
            shutdown,
            services,
            peer_uid,
        );
    }

    let request: Request = match serde_json::from_str(&request_raw) {
        Ok(request) => request,
        Err(err) => {
            let response = Response::err_code(
                ErrorCode::InvalidRequest,
                format!("invalid request payload: {err}"),
                operation::new_id(),
            );
            write_response(&mut stream, &response)?;
            return Ok(());
        }
    };

    let project = request
        .project
        .clone()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string());
    let _project = crate::project::ProjectScope::enter(Some(&project));
    // One request is one operation. The id is the trace id the caller is told
    // about, the id the lifecycle journal records, and the id every log line and
    // phase timing for this request carries.
    let operation_id = request
        .operation_id
        .as_deref()
        .filter(|id| operation::is_valid_id(id))
        .map(str::to_string)
        .unwrap_or_else(operation::new_id);
    operation::set_current(Some(operation_id.clone()));
    let _clear = ClearOperationOnDrop;
    // Started after the id is set and before the guard, so the request-level
    // timing is dropped while the id is still current and its log line can name
    // the operation. Reading and parsing the request are not part of this span;
    // they are the request's own transport cost, not the work it asks for.
    let _request_total = crate::perf::Timer::request("daemon.request");

    // A lifecycle operation is worth one line at the default level: it is how an
    // operator ties a command to the journal record and the phase timings for the
    // same operation. A read-only request stays quiet, so the log is not doubled
    // for status polling.
    if dispatch::action_is_lifecycle(&request.action) {
        tracing::info!(
            operation_id = %operation_id,
            action = %request.action,
            "lifecycle operation started"
        );
    }

    let peer_uid = match peer_uid_override {
        Some(uid) => uid,
        None => {
            let (uid, gid, pid) = peer_creds(&stream).context("failed to resolve peer uid")?;
            operation::set_peer(Some((gid, pid)));
            uid
        }
    };
    operation::set_actor(Some(peer_uid));
    if !services.rate_limiter.allow(peer_uid) {
        let response = Response::err_code(
            ErrorCode::RateLimited,
            format!(
                "rate limit exceeded for uid {} (max {} requests per {}s)",
                peer_uid,
                RATE_LIMIT_MAX_REQUESTS,
                RATE_LIMIT_WINDOW.as_secs()
            ),
            operation_id,
        );
        write_response(&mut stream, &response)?;
        return Ok(());
    }
    if let Err(error) =
        super::project_scope::authorize(&services.projects, &project, peer_uid, &request.action)
    {
        let code = crate::error::code_of(&error);
        audit_denial(
            services,
            peer_uid,
            &request.action,
            &operation_target(&request.params),
            &operation_id,
            code,
        );
        let response = Response::err_code(code, format!("{error:#}"), operation_id);
        write_response(&mut stream, &response)?;
        return Ok(());
    }
    if let Err(error) = super::project_scope::check_request(&services.projects, &project) {
        let response = Response::err_code(
            crate::error::code_of(&error),
            format!("{error:#}"),
            operation_id,
        );
        write_response(&mut stream, &response)?;
        return Ok(());
    }
    if let Err(err) = policy::authorize(&config.state_dir, peer_uid, &request.action) {
        audit_denial(
            services,
            peer_uid,
            &request.action,
            &operation_target(&request.params),
            &operation_id,
            ErrorCode::PolicyDenied,
        );
        let response = Response::err_code(ErrorCode::PolicyDenied, err.to_string(), operation_id);
        write_response(&mut stream, &response)?;
        return Ok(());
    }
    if matches!(
        request.action.as_str(),
        "sandbox.stop" | "sandbox.destroy" | "workspace.stop" | "workspace.destroy"
    ) {
        let (sandbox, workspace) = target_names(&request.params);
        if let Some(lease) = services
            .lease_manager
            .blocking_lease(sandbox.as_deref(), workspace.as_deref())
        {
            let response = Response::err_code(
                ErrorCode::Conflict,
                format!(
                    "target is held by lease {} ({}); release it before stopping",
                    lease.lease_id, lease.holder
                ),
                operation_id,
            );
            write_response(&mut stream, &response)?;
            return Ok(());
        }
    }

    if services.draining.load(std::sync::atomic::Ordering::SeqCst)
        && dispatch::action_is_lifecycle(&request.action)
        && request.action != "shutdown"
        && !request.action.contains("cancel")
    {
        let response = Response::err_code(
            ErrorCode::DaemonDraining,
            "daemon is draining; retry after it restarts",
            operation_id,
        );
        write_response(&mut stream, &response)?;
        return Ok(());
    }

    // A lifecycle operation is registered so shutdown can name what it
    // interrupted, and so a report of "nothing was running" is evidence rather
    // than silence. Read-only requests are not registered: they are short, and
    // registering them would make shutdown wait on status polling.
    let active = dispatch::action_is_lifecycle(&request.action).then(|| {
        services.active_operations.begin(
            &operation_id,
            &request.action,
            &operation_target(&request.params),
            &project,
            peer_uid,
        )
    });
    let _cancellation = operation::CancellationScope::enter(
        active.as_ref().map(|guard| guard.cancellation_token()),
    );

    let request_action = request.action.clone();
    let request_target = operation_target(&request.params);
    let (event_sandbox, event_workspace) = target_names(&request.params);
    let lifecycle = dispatch::action_is_lifecycle(&request_action);
    if lifecycle {
        super::events::operation_started(
            &services.events,
            &operation_id,
            &request_action,
            event_sandbox.as_deref(),
            event_workspace.as_deref(),
        );
    }
    let _dispatch = crate::perf::Timer::new("daemon.dispatch");
    let metrics_started = Instant::now();
    let phase_observer = lifecycle.then(|| {
        let broker = Arc::clone(&services.events);
        let operation_id = operation_id.clone();
        let action = request_action.clone();
        let sandbox = event_sandbox.clone();
        let workspace = event_workspace.clone();
        Rc::new(move |phase: &str| {
            super::events::operation_phase(
                &broker,
                &operation_id,
                &action,
                sandbox.as_deref(),
                workspace.as_deref(),
                phase,
            );
        }) as operation::PhaseObserver
    });
    let response = operation::with_phase_observer(phase_observer, || {
        match dispatch::dispatch(request, config, shutdown, services, Some(&stream)) {
            Ok(result) => Response::ok(result, operation_id.clone()),
            Err(err) => {
                // A lifecycle failure is the one place the id is worth repeating at
                // the default log level: it is how an operator finds the journal
                // record for the operation that failed.
                tracing::error!(
                    action = %request_action,
                    target = %request_target,
                    error = %format!("{err:#}"),
                    "request failed"
                );
                // The whole chain, not only the outermost message. A lifecycle failure
                // is usually a context wrapped around the call that actually failed
                // ("failed to initialize workspace storage <path>: ... truncate: File
                // too large"), and sending only the outer half leaves the client with a
                // message that names what was attempted and not why it failed. The log
                // line above already carries the chain; this is what makes the CLI
                // agree with it.
                Response::err_code(
                    crate::error::code_of(&err),
                    format!("{err:#}"),
                    operation_id.clone(),
                )
            }
        }
    });
    drop(_dispatch);

    if lifecycle {
        metrics::operation_finished(
            &request_action,
            if response.ok {
                "succeeded"
            } else if response.code == Some(ErrorCode::Cancelled) {
                "cancelled"
            } else {
                "failed"
            },
            metrics_started.elapsed(),
        );
        if let Some(result) = response.result.as_ref() {
            if let (Some(previous), Some(current)) = (
                result
                    .get("previous_state")
                    .and_then(serde_json::Value::as_str),
                result
                    .get("current_state")
                    .and_then(serde_json::Value::as_str),
            ) {
                if previous != current {
                    super::events::state_changed(
                        &services.events,
                        event_sandbox.as_deref(),
                        event_workspace.as_deref(),
                        &operation_id,
                        previous,
                        current,
                    );
                }
            }
        }
        super::events::operation_finished(
            &services.events,
            &operation_id,
            &request_action,
            event_sandbox.as_deref(),
            event_workspace.as_deref(),
            response.ok,
            response.error.as_deref(),
        );
    }

    if dispatch::action_is_audited(&request_action) {
        if let Err(error) = services.audit.append(NewEntry {
            actor_uid: peer_uid,
            actor_gid: operation::peer().map(|(gid, _)| gid),
            client: None,
            connection: operation::connection(),
            action: &request_action,
            target: &request_target,
            operation_id: Some(&operation_id),
            result: if response.ok { "succeeded" } else { "failed" },
            error_code: response.code.map(|code| code.as_str()),
            details: operation::take_audit_details(),
        }) {
            tracing::warn!("failed to append audit entry: {error:#}");
        }
    }

    write_response(&mut stream, &response)?;
    Ok(())
}

fn audit_denial(
    services: &services::DaemonServices,
    peer_uid: u32,
    action: &str,
    target: &str,
    operation_id: &str,
    code: ErrorCode,
) {
    if let Err(error) = services.audit.append(NewEntry {
        actor_uid: peer_uid,
        actor_gid: operation::peer().map(|(gid, _)| gid),
        client: None,
        connection: operation::connection(),
        action,
        target,
        operation_id: Some(operation_id),
        result: "denied",
        error_code: Some(code.as_str()),
        details: None,
    }) {
        tracing::warn!("failed to append authorization-denial audit entry: {error:#}");
    }
}

fn target_names(params: &serde_json::Value) -> (Option<String>, Option<String>) {
    let field = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| params.get(*name).and_then(serde_json::Value::as_str))
            .map(str::to_string)
    };
    (
        field(&["sandbox", "sandbox_id", "name"]),
        field(&["workspace", "workspace_id"]),
    )
}

/// A short human label for what a request acts on, for shutdown reporting.
///
/// The sandbox and workspace names are the two things an operator needs to find
/// the affected state, and both are optional, so whatever the request carries is
/// used and the rest is left out rather than invented.
fn operation_target(params: &serde_json::Value) -> String {
    let field = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| params.get(*name).and_then(serde_json::Value::as_str))
    };
    let sandbox = field(&["sandbox", "sandbox_id", "name"]);
    let workspace = field(&["workspace", "workspace_id"]);
    match (sandbox, workspace) {
        (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
        (Some(sandbox), None) => sandbox.to_string(),
        (None, Some(workspace)) => workspace.to_string(),
        (None, None) => "-".to_string(),
    }
}

/// Clear the thread-local operation id when the request that set it finishes.
///
/// A worker thread outlives the request, and a later request that does not set an
/// id would otherwise inherit this one.
struct ClearOperationOnDrop;

impl Drop for ClearOperationOnDrop {
    fn drop(&mut self) {
        operation::set_current(None);
        operation::set_actor(None);
    }
}

fn write_response(stream: &mut UnixStream, response: &Response) -> Result<()> {
    let payload = serde_json::to_vec(&response)?;
    stream.write_all(&payload)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

pub(super) fn peer_creds(stream: &UnixStream) -> Result<(u32, u32, i32)> {
    let creds =
        getsockopt(stream, PeerCredentials).context("getsockopt(PeerCredentials) failed")?;
    Ok((creds.uid(), creds.gid(), creds.pid()))
}

fn read_request_line(stream: &UnixStream) -> Result<Option<String>> {
    let mut reader = stream.try_clone()?;
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let read = reader
            .read(&mut byte)
            .context("failed to read request line")?;
        if read == 0 {
            break;
        }
        raw.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if raw.len() > MAX_REQUEST_BYTES {
            bail!("request exceeds maximum size ({} bytes)", MAX_REQUEST_BYTES);
        }
    }

    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    if !raw.ends_with(b"\n") {
        bail!("request must be newline-terminated");
    }
    String::from_utf8(raw)
        .map(Some)
        .context("request line is not valid UTF-8")
}

fn is_http_request(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    matches!(method, "GET" | "PUT" | "POST" | "DELETE")
        && target.starts_with('/')
        && version.starts_with("HTTP/1.")
}

#[cfg(test)]
#[path = "../../tests/src/daemon/request.rs"]
mod tests;
