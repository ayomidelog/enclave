use std::path::Path;
use std::time::{Duration, Instant};

use enclave_protocol::{
    ApiError, ErrorCode, Operation, OperationActor, OperationPhase, OperationState, OperationTarget,
};

use crate::operation::{self, OperationRecord, OperationStatus};

pub(super) fn get(state_dir: &Path, id: &str) -> Result<serde_json::Value, ApiError> {
    let record = operation::load(state_dir, id).map_err(|_| not_found(id))?;
    serde_json::to_value(to_api(record))
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

pub(super) fn list(
    state_dir: &Path,
    limit: usize,
    kind: Option<&str>,
    state: Option<&str>,
    target: Option<&str>,
) -> Result<serde_json::Value, ApiError> {
    let records = operation::list(state_dir, limit)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    let records = records.into_iter().filter(|record| {
        kind.is_none_or(|kind| record.kind == kind)
            && state.is_none_or(|state| status_wire(&record.status) == state)
            && target.is_none_or(|target| record.target.contains(target))
    });
    let operations: Vec<Operation> = records.map(to_api).collect();
    serde_json::to_value(operations)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

pub(super) fn wait(
    state_dir: &Path,
    id: &str,
    timeout: Duration,
) -> Result<serde_json::Value, ApiError> {
    let started = Instant::now();
    loop {
        let record = operation::load(state_dir, id).map_err(|_| not_found(id))?;
        if record.status.is_terminal() {
            return serde_json::to_value(to_api(record))
                .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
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
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn cancel(state_dir: &Path, id: &str) -> Result<serde_json::Value, ApiError> {
    let record = operation::load(state_dir, id).map_err(|_| not_found(id))?;
    if record.status.is_terminal() {
        return serde_json::to_value(to_api(record))
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()));
    }
    Err(ApiError::new(
        ErrorCode::OperationInProgress,
        format!("operation {id} is already committed and cannot be cancelled"),
    )
    .with_details(serde_json::json!({ "operation_id": id }))
    .with_hint("wait for the operation to finish, then inspect whether it needs doctor --repair"))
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
        OperationStatus::Running => "running",
        OperationStatus::Succeeded => "succeeded",
        OperationStatus::Failed => "failed",
    }
}

fn to_api(record: OperationRecord) -> Operation {
    let state = match record.status {
        OperationStatus::Planned | OperationStatus::Running => OperationState::Running,
        OperationStatus::Succeeded => OperationState::Succeeded,
        OperationStatus::Failed => OperationState::Failed,
    };
    let mut target = OperationTarget::empty();
    if let Some((sandbox, workspace)) = record.target.split_once('/') {
        target.sandbox = Some(sandbox.to_string());
        target.workspace = Some(workspace.to_string());
    } else if record.target != "-" {
        target.sandbox = Some(record.target.clone());
    }
    let finished_at = (record.updated_at != record.started_at).then_some(record.updated_at.clone());
    Operation {
        operation_id: record.id,
        kind: record.kind,
        state,
        project: "default".to_string(),
        target,
        actor: OperationActor {
            uid: 0,
            client: None,
        },
        started_at: record.started_at,
        finished_at,
        phases: Vec::<OperationPhase>::new(),
        result: None,
        error: record
            .error
            .map(|message| ApiError::new(ErrorCode::Internal, message)),
    }
}
