use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::daemon::lease_manager::{LeaseTarget, OnRelease};

use super::handlers::Env;

pub(super) fn list(env: &Env<'_>) -> Result<Value, ApiError> {
    serde_json::to_value(
        env.services
            .lease_manager
            .list_for(crate::project::current().as_str()),
    )
    .map_err(internal)
}

pub(super) fn acquire(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let mut target = body
        .get("target")
        .and_then(|target| serde_json::from_value::<LeaseTarget>(target.clone()).ok())
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'target' object"))?;
    if target.sandbox.is_none() && target.workspace.is_none() && target.project.is_none() {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "lease target must name a project, sandbox, or workspace",
        ));
    }
    if let Some(project) = target.project.as_deref() {
        if target.sandbox.is_some() || target.workspace.is_some() {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "a project lease target cannot also name a sandbox or workspace",
            ));
        }
        if project != crate::project::current() {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "a lease can only attach to the current project",
            ));
        }
    }
    if let Some(sandbox) = target.sandbox.as_deref() {
        super::super::project_scope::ensure_resource(
            &env.config.state_dir,
            &json!({ "sandbox": sandbox }),
        )
        .map_err(|error| {
            super::error::from_internal(
                &error,
                &super::error::Context {
                    target: super::error::Target::Sandbox,
                    sandbox: Some(sandbox),
                    workspace: None,
                    action: "lease.acquire",
                },
            )
        })?;
    } else if let Some(workspace) = target.workspace.as_deref() {
        let exists = crate::workspace::list_workspaces(&env.config.state_dir, None)
            .map_err(internal_anyhow)?
            .iter()
            .any(|entry| entry.id == workspace || entry.name == workspace);
        if !exists {
            return Err(ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace '{workspace}' was not found in this project"),
            ));
        }
    }
    canonicalize_target(&env.config.state_dir, &mut target);
    let holder = body
        .get("holder")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_string();
    let ttl = ttl_ms(body)?;
    let on_release: OnRelease = body
        .get("on_release")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid 'on_release': {error}"),
            )
        })?
        .unwrap_or_default();
    if !crate::daemon::lease_release::is_valid_action(&on_release.workspaces) {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "invalid 'on_release.workspaces': expected keep, stop, pause, or destroy, got '{}'",
                on_release.workspaces
            ),
        ));
    }
    if let Some(follow_up) = on_release.if_last.as_deref() {
        if !crate::daemon::lease_release::is_valid_action(follow_up) {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "invalid 'on_release.if_last': expected keep, stop, pause, or destroy, got '{follow_up}'"
                ),
            ));
        }
    }
    let uid = env.peer_uid;
    let connection_bound = body
        .get("bind")
        .or_else(|| body.get("connection_bound"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let view = env
        .services
        .lease_manager
        .acquire(crate::daemon::lease_manager::LeaseRequest {
            uid,
            target,
            holder,
            ttl,
            on_release,
            connection_bound,
            project: crate::project::current(),
        });
    env.services.events.publish(
        enclave_protocol::EventType::LeaseAcquired,
        view.target.sandbox.clone(),
        view.target.workspace.clone(),
        None,
        json!({
            "lease_id": view.lease_id,
            "holder": view.holder,
            "connection_bound": view.connection_bound,
        }),
    );
    serde_json::to_value(view).map_err(internal)
}

pub(super) fn get(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .list_for(crate::project::current().as_str())
        .into_iter()
        .find(|lease| lease.lease_id == id)
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn renew(id: &str, body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let ttl = ttl_ms(body)?;
    let lease = env
        .services
        .lease_manager
        .renew_for(id, &crate::project::current(), ttl)
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn release(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .release_for(id, &crate::project::current())
        .ok_or_else(|| not_found(id))?;
    let outcome = crate::daemon::lease_release::release(env.config, env.services, &lease);
    env.services.events.publish(
        enclave_protocol::EventType::LeaseReleased,
        lease.target.sandbox.clone(),
        lease.target.workspace.clone(),
        None,
        json!({
            "lease_id": lease.lease_id,
            "holder": lease.holder,
            "reason": "released",
            "release": outcome,
        }),
    );
    Ok(outcome)
}

struct MonitorEntry {
    config: crate::daemon::DaemonConfig,
    services: crate::daemon::services::DaemonServices,
    stream: UnixStream,
    /// Insert generation: a poll snapshot taken for a previous entry under
    /// the same lease id must not release the replacement entry.
    generation: u64,
}

static NEXT_MONITOR_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

static MONITORS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, MonitorEntry>>,
> = std::sync::OnceLock::new();
static WATCHER_STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();

fn monitors() -> &'static std::sync::Mutex<std::collections::HashMap<String, MonitorEntry>> {
    MONITORS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Strict ttl_ms: absent/null means the default TTL, an integer sets it,
/// anything else (string, float, negative) is a client error instead of
/// silently falling back to the default (on_release is validated the same way).
fn ttl_ms(body: &Value) -> Result<Option<Duration>, ApiError> {
    match body.get("ttl_ms") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(|ms| Some(Duration::from_millis(ms)))
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    "ttl_ms must be a non-negative integer",
                )
            }),
    }
}

pub(super) fn spawn_connection_monitor(
    config: crate::daemon::DaemonConfig,
    services: crate::daemon::services::DaemonServices,
    lease_id: String,
    stream: UnixStream,
) {
    // One watcher thread for all leases: a thread per lease exhausts
    // the process under many holders.
    // Recover a poisoned lock instead of silently dropping the lease:
    // the client was already told it is connection-bound.
    monitors()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            lease_id.clone(),
            MonitorEntry {
                config,
                services,
                stream,
                generation: NEXT_MONITOR_GENERATION
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            },
        );
    WATCHER_STARTED.get_or_init(|| {
        if let Err(error) = std::thread::Builder::new()
            .name("enclave-lease-watcher".to_string())
            .spawn(watcher_loop)
        {
            tracing::error!("failed to spawn lease watcher (connection-bound leases will not auto-release): {error:#}");
        }
    });
}

/// Poll every bound connection for hangup, releasing dead ones. The
/// watcher never reads: these connections are keep-alive, so protocol
/// bytes belong to the worker, and only a full close (not a
/// half-close) ends the lease.
fn watcher_loop() {
    use std::os::fd::AsRawFd;
    loop {
        // Snapshot dup'd fds (owned) plus the entry generation: polling a
        // bare fd number after unlocking races fd reuse (a closed entry's
        // number can be recycled by an unrelated socket), and a stale
        // snapshot must never release a replacement entry under the same id.
        let fds: Vec<(String, u64, UnixStream)> = monitors()
            .lock()
            .map(|monitors| {
                monitors
                    .iter()
                    .filter_map(|(id, entry)| {
                        entry
                            .stream
                            .try_clone()
                            .ok()
                            .map(|dup| (id.clone(), entry.generation, dup))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if fds.is_empty() {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let mut pollfds: Vec<libc::pollfd> = fds
            .iter()
            .map(|(_, _, fd)| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: 0,
                revents: 0,
            })
            .collect();
        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as _, 1000) };
        if ready <= 0 {
            continue;
        }
        for (index, pollfd) in pollfds.iter().enumerate() {
            if pollfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0 {
                continue;
            }
            let (lease_id, generation, _) = &fds[index];
            let entry = monitors().lock().ok().and_then(|mut monitors| {
                let current = monitors.get(lease_id).map(|entry| entry.generation);
                if current == Some(*generation) {
                    monitors.remove_entry(lease_id).map(|(_, entry)| entry)
                } else {
                    None
                }
            });
            let Some(entry) = entry else {
                continue;
            };
            release_disconnected(entry.config, entry.services, lease_id);
        }
    }
}

fn release_disconnected(
    config: crate::daemon::DaemonConfig,
    services: crate::daemon::services::DaemonServices,
    lease_id: &str,
) {
    let Some(lease) = services.lease_manager.release(lease_id) else {
        return;
    };
    let release = crate::daemon::lease_release::release(&config, &services, &lease);
    tracing::info!(
        lease = %lease.lease_id,
        holder = %lease.holder,
        "connection-bound lease released after disconnect"
    );
    services.events.publish(
        enclave_protocol::EventType::LeaseReleased,
        lease.target.sandbox.clone(),
        lease.target.workspace.clone(),
        None,
        json!({
            "lease_id": lease.lease_id,
            "holder": lease.holder,
            "reason": "connection_closed",
            "release": release,
        }),
    );
}

fn not_found(id: &str) -> ApiError {
    ApiError::new(
        ErrorCode::OperationNotFound,
        format!("lease {id} was not found"),
    )
    .with_details(json!({ "lease_id": id }))
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}

fn internal_anyhow(error: anyhow::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("{error:#}"))
}

/// Rewrite a lease target's selectors to registry ids.
///
/// Callers name sandboxes and workspaces; protection checks (the sweeper,
/// stop/destroy admission) compare stored targets against resolved records.
/// Storing the caller's spelling verbatim meant a lease taken by workspace
/// id never matched the sweeper's by-name check, so an idle sweep could stop
/// a workspace under a live lease. Canonicalizing at acquire makes every
/// stored target an id pair; unresolvable spellings are left as given.
fn canonicalize_target(state_dir: &std::path::Path, target: &mut LeaseTarget) {
    let resolved = crate::registry::with_registry(state_dir, |registry| {
        let mut resolved_sandbox: Option<String> = None;
        if let Some(sandbox) = target.sandbox.as_deref() {
            if let Ok(id) = crate::sandbox::resolve_sandbox_id(registry, sandbox) {
                resolved_sandbox = Some(id);
            }
        }
        let mut resolved_workspace: Option<String> = None;
        if let Some(workspace) = target.workspace.as_deref() {
            let sandbox_filter = resolved_sandbox.clone().or_else(|| target.sandbox.clone());
            let current_project = crate::project::current();
            let found = registry
                .sandboxes
                .iter()
                .filter(|(sandbox_id, entry)| {
                    // Project-scoped like the acquire existence check:
                    // with duplicate workspace names across projects, an
                    // unscoped scan could canonicalize to another
                    // project's workspace.
                    crate::project::sandbox_project(&entry.metadata) == current_project
                        && sandbox_filter
                            .as_deref()
                            .is_none_or(|selected| selected == sandbox_id.as_str())
                })
                .find_map(|(sandbox_id, entry)| {
                    entry
                        .workspaces
                        .values()
                        .find(|candidate| candidate.id == workspace || candidate.name == workspace)
                        .map(|candidate| (sandbox_id.clone(), candidate.id.clone()))
                });
            if let Some((sandbox_id, workspace_id)) = found {
                if resolved_sandbox.is_none() && target.sandbox.is_none() {
                    resolved_sandbox = Some(sandbox_id);
                }
                resolved_workspace = Some(workspace_id);
            }
        }
        Ok((resolved_sandbox, resolved_workspace))
    });
    if let Ok((sandbox_id, workspace_id)) = resolved {
        if let Some(id) = sandbox_id {
            target.sandbox = Some(id);
        }
        if let Some(id) = workspace_id {
            target.workspace = Some(id);
        }
    }
}
