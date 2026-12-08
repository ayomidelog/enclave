use std::path::Path;
use std::time::{Duration, Instant};

use enclave_protocol::{
    ApiError, ErrorCode, Operation, OperationActor, OperationPhase, OperationState, OperationTarget,
};

use crate::daemon::active_operations::ActiveOperations;
use crate::operation::{self, OperationRecord, OperationStatus};

/// Load a record, reserving 404 for a genuinely absent journal: IO and
/// corruption failures are Internal, not masked as not-found.
fn load_record(state_dir: &Path, id: &str) -> Result<OperationRecord, ApiError> {
    operation::load(state_dir, id).map_err(|error| {
        let absent = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
        });
        if absent {
            not_found(id)
        } else {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to load operation {id}: {error:#}"),
            )
        }
    })
}

pub(super) fn get(
    state_dir: &Path,
    id: &str,
    project: &str,
) -> Result<serde_json::Value, ApiError> {
    let record = load_record(state_dir, id)?;
    if record.project != project {
        return Err(not_found(id));
    }
    serde_json::to_value(to_api(record))
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

pub(super) fn list(
    state_dir: &Path,
    limit: usize,
    kind: Option<&str>,
    state: Option<&str>,
    target: Option<&str>,
    project: &str,
) -> Result<serde_json::Value, ApiError> {
    let records = operation::list(state_dir, limit)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    let records = records.into_iter().filter(|record| {
        record.project == project
            && kind.is_none_or(|kind| record.kind == kind)
            && state.is_none_or(|state| status_wire(&record.status) == state)
            && target.is_none_or(|target| record.target.contains(target))
    });
    let operations: Vec<Operation> = records.map(to_api).collect();
    serde_json::to_value(operations)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

pub(super) fn logs(
    state_dir: &Path,
    id: &str,
    project: &str,
) -> Result<serde_json::Value, ApiError> {
    let record = load_record(state_dir, id)?;
    if record.project != project {
        return Err(not_found(id));
    }
    Ok(serde_json::json!({
        "operation_id": id,
        "logs": crate::logging::operation::get(id),
    }))
}

pub(super) fn wait(
    state_dir: &Path,
    id: &str,
    timeout: Duration,
    project: &str,
    active: &crate::daemon::active_operations::ActiveOperations,
    peer: Option<&std::os::unix::net::UnixStream>,
) -> Result<serde_json::Value, ApiError> {
    let started = Instant::now();
    loop {
        let record = load_record(state_dir, id)?;
        if record.project != project {
            return Err(not_found(id));
        }
        if record.status.is_terminal() {
            return serde_json::to_value(to_api(record))
                .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
        }
        if peer_gone(peer) {
            // The answer has nowhere to go: free the worker instead of
            // holding it to the timeout for a client that left.
            return Err(ApiError::new(
                ErrorCode::OperationCancelled,
                format!("client disconnected while waiting for operation {id}"),
            )
            .with_details(serde_json::json!({ "operation_id": id })));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "operation {id} did not finish within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(serde_json::json!({ "operation_id": id })));
        }
        // Sleep until the registry reports this operation done, the
        // peer check cadence, or the deadline — whichever first. Ops
        // that bypass the registry still resolve through the file
        // re-check when the slice lapses.
        let remaining = timeout.saturating_sub(started.elapsed());
        let slice = remaining.min(Duration::from_millis(250));
        if active.get(id).is_some() {
            active.wait_for_removal(id, slice);
        } else {
            std::thread::sleep(slice);
        }
    }
}

/// Whether the waiting client went away, without consuming anything:
/// these connections may pipeline, so protocol bytes belong to the
/// reader. A hangup counts even with bytes still pending (a peek
/// would see the data and miss the close); a mere half-close does
/// not, since a client that stopped writing may still be reading.
fn peer_gone(peer: Option<&std::os::unix::net::UnixStream>) -> bool {
    let Some(stream) = peer else {
        return false;
    };
    use std::os::fd::AsRawFd;
    let mut pollfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: one borrowed fd, return-only revents.
    let ready = unsafe { libc::poll(&mut pollfd, 1, 0) };
    if ready < 0 {
        return false;
    }
    pollfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

pub(super) fn cancel(
    state_dir: &Path,
    id: &str,
    active: &ActiveOperations,
    project: &str,
) -> Result<serde_json::Value, ApiError> {
    let requested = active.request_cancel(id);
    let record = match operation::load(state_dir, id) {
        Ok(record) => record,
        Err(_) if requested => {
            let operation = active.get(id).ok_or_else(|| not_found(id))?;
            if operation.project != project {
                return Err(not_found(id));
            }
            return serde_json::to_value(active_to_api(&operation))
                .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
        }
        Err(_) => return Err(not_found(id)),
    };
    if record.project != project {
        return Err(not_found(id));
    }
    if record.status.is_terminal() {
        return serde_json::to_value(to_api(record))
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
    }
    let record = if requested {
        let _ = operation::mark_cancelling(state_dir, id);
        operation::load(state_dir, id).unwrap_or(record)
    } else {
        operation::cancel_record(
            state_dir,
            id,
            "operation was not running in this daemon; marked cancelled",
        )
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?
    };
    serde_json::to_value(to_api(record))
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

fn active_to_api(operation: &crate::daemon::active_operations::ActiveOperation) -> Operation {
    Operation {
        operation_id: operation.id.clone(),
        kind: operation.action.clone(),
        state: OperationState::Running,
        project: operation.project.clone(),
        target: target_value(&operation.target),
        actor: OperationActor {
            uid: operation.actor_uid,
            client: None,
        },
        started_at: operation.started_at.clone(),
        finished_at: None,
        phases: Vec::new(),
        result: None,
        error: None,
    }
}

fn target_value(target: &str) -> OperationTarget {
    let mut value = OperationTarget::empty();
    if let Some((sandbox, workspace)) = target.split_once('/') {
        value.sandbox = Some(sandbox.to_string());
        value.workspace = Some(workspace.to_string());
    } else if target != "-" {
        value.sandbox = Some(target.to_string());
    }
    value
}

fn not_found(id: &str) -> ApiError {
    ApiError::new(
        ErrorCode::OperationNotFound,
        format!("operation {id} was not found"),
    )
    .with_details(serde_json::json!({ "operation_id": id }))
}

fn status_wire(status: &OperationStatus) -> &'static str {
    match status {
        OperationStatus::Planned => "planned",
        OperationStatus::Queued => "queued",
        OperationStatus::Running => "running",
        OperationStatus::Succeeded => "succeeded",
        OperationStatus::Failed => "failed",
        OperationStatus::Cancelled => "cancelled",
    }
}

pub(super) fn to_api(record: OperationRecord) -> Operation {
    let state = match record.status {
        OperationStatus::Planned | OperationStatus::Running => OperationState::Running,
        OperationStatus::Queued => OperationState::Queued,
        OperationStatus::Succeeded => OperationState::Succeeded,
        OperationStatus::Failed => OperationState::Failed,
        OperationStatus::Cancelled => OperationState::Cancelled,
    };
    let target = target_value(&record.target);
    let finished_at = record
        .status
        .is_terminal()
        .then(|| record.updated_at.clone());
    let phases = record
        .phases
        .iter()
        .map(|phase| OperationPhase {
            name: phase.name.clone(),
            ms: phase.ms,
        })
        .collect();
    let cancelled = record.status == OperationStatus::Cancelled;
    let error_code = record.error_code.clone();
    let result = record.result;
    Operation {
        operation_id: record.id,
        kind: record.kind,
        state,
        project: record.project,
        target,
        actor: OperationActor {
            uid: record.actor_uid,
            client: None,
        },
        started_at: record.started_at,
        finished_at,
        phases,
        result,
        error: record.error.map(|message| {
            let code = error_code
                .as_deref()
                .and_then(|wire| {
                    serde_json::from_value(serde_json::Value::String(wire.to_string())).ok()
                })
                .unwrap_or(if cancelled {
                    ErrorCode::OperationCancelled
                } else {
                    ErrorCode::Internal
                });
            ApiError::new(code, message)
        }),
    }
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/operations.rs"]
mod tests;
