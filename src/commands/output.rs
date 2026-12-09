use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Error;
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use serde_json::Value;

static JSON_MODE: AtomicBool = AtomicBool::new(false);
static NON_INTERACTIVE: AtomicBool = AtomicBool::new(false);
static ASSUME_YES: AtomicBool = AtomicBool::new(false);

pub fn set_json(enabled: bool) {
    JSON_MODE.store(enabled, Ordering::Relaxed);
}

pub(crate) fn set_confirmation_policy(non_interactive: bool, assume_yes: bool) {
    NON_INTERACTIVE.store(non_interactive, Ordering::Relaxed);
    ASSUME_YES.store(assume_yes, Ordering::Relaxed);
}

pub(crate) fn non_interactive() -> bool {
    NON_INTERACTIVE.load(Ordering::Relaxed)
}

pub(crate) fn assume_yes() -> bool {
    ASSUME_YES.load(Ordering::Relaxed)
}

pub(crate) fn declined(message: impl Into<String>) -> Error {
    Error::new(
        ApiError::new(ErrorCode::OperationDeclined, message)
            .with_hint("pass --yes to confirm without a prompt"),
    )
}

pub fn is_json() -> bool {
    JSON_MODE.load(Ordering::Relaxed)
}

pub fn emit(data: Value) -> anyhow::Result<()> {
    let operation_id =
        crate::client::last_operation_id().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let envelope = Envelope::success(operation_id, data);
    println!("{}", serde_json::to_string(&envelope)?);
    Ok(())
}

pub fn emit_failure(error: &Error) {
    let (code, message, retryable) = match find_api_error(error) {
        Some(api) => (api.code, api.message.clone(), api.retryable),
        None => {
            let code = resolve_code(error);
            (code, format!("{error:#}"), code.retryable())
        }
    };
    let mut api = ApiError::new(code, message);
    api.retryable = retryable;
    let operation_id =
        crate::client::last_operation_id().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let envelope: Envelope<Value> = Envelope::failure(operation_id, api);
    match serde_json::to_string(&envelope) {
        Ok(encoded) => println!("{encoded}"),
        Err(encode_error) => eprintln!("failed to encode error envelope: {encode_error}"),
    }
}

pub fn process_exit_code(error: &Error) -> i32 {
    resolve_code(error).cli_exit_code()
}

fn resolve_code(error: &Error) -> ErrorCode {
    if let Some(api) = find_api_error(error) {
        return api.code;
    }
    if let Some(exit) = find_cli_exit(error) {
        return match exit.code() {
            super::exit::EXIT_TOKEN_EXISTS => ErrorCode::PathExists,
            super::exit::EXIT_INVALID_INPUT => ErrorCode::InvalidArgument,
            _ => ErrorCode::Internal,
        };
    }
    match crate::error::code_of(error) {
        crate::error::ErrorCode::InvalidRequest => ErrorCode::InvalidArgument,
        crate::error::ErrorCode::NotFound => match detail(error, "resource").as_deref() {
            Some("sandbox") => ErrorCode::SandboxNotFound,
            Some("workspace") => ErrorCode::WorkspaceNotFound,
            _ => ErrorCode::PathNotFound,
        },
        crate::error::ErrorCode::Conflict => match detail(error, "conflict").as_deref() {
            Some("ambiguous") => ErrorCode::InvalidArgument,
            _ => ErrorCode::WorkspaceAlreadyExists,
        },
        crate::error::ErrorCode::RateLimited => ErrorCode::RateLimited,
        crate::error::ErrorCode::QueueFull => ErrorCode::QueueFull,
        crate::error::ErrorCode::DaemonDraining => ErrorCode::DaemonDraining,
        crate::error::ErrorCode::PolicyDenied => ErrorCode::PolicyDenied,
        crate::error::ErrorCode::ProjectForbidden => ErrorCode::ProjectForbidden,
        crate::error::ErrorCode::Unsupported => ErrorCode::UnsupportedCapability,
        crate::error::ErrorCode::Timeout => ErrorCode::OperationTimeout,
        crate::error::ErrorCode::Cancelled => ErrorCode::OperationCancelled,
        crate::error::ErrorCode::CleanupIncomplete => ErrorCode::CleanupIncomplete,
        crate::error::ErrorCode::PluginUnavailable => ErrorCode::PluginUnavailable,
        crate::error::ErrorCode::CloneSourceBusy => ErrorCode::CloneSourceBusy,
        crate::error::ErrorCode::RuntimeVerificationFailed => ErrorCode::RuntimeVerificationFailed,
        crate::error::ErrorCode::NetworkPolicyInvalid => ErrorCode::NetworkPolicyInvalid,
        crate::error::ErrorCode::NetworkPolicyUnsupported => ErrorCode::NetworkPolicyUnsupported,
        crate::error::ErrorCode::NetworkPolicyApplyFailed => ErrorCode::NetworkPolicyApplyFailed,
        // Mirrors the API mapping: ceiling breaches present as POLICY_DENIED.
        crate::error::ErrorCode::NetworkCeilingExceeded => ErrorCode::PolicyDenied,
        crate::error::ErrorCode::NetworkListNotFound => ErrorCode::NetworkListNotFound,
        crate::error::ErrorCode::NetworkListFetchFailed => ErrorCode::NetworkListFetchFailed,
        crate::error::ErrorCode::NetworkListDigestMismatch => ErrorCode::NetworkListDigestMismatch,
        crate::error::ErrorCode::NetworkListConfirmationRequired => {
            ErrorCode::NetworkListConfirmationRequired
        }
        crate::error::ErrorCode::NetworkCaUnavailable => ErrorCode::NetworkCaUnavailable,
        crate::error::ErrorCode::NetworkModeForbidden => ErrorCode::NetworkModeForbidden,
        crate::error::ErrorCode::NetworkEnforcerUnavailable => {
            ErrorCode::NetworkEnforcerUnavailable
        }
        crate::error::ErrorCode::Internal => ErrorCode::Internal,
    }
}

fn detail(error: &Error, key: &str) -> Option<String> {
    crate::error::details_of(error)
        .as_ref()
        .and_then(|details| details.get(key))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn find_api_error(error: &Error) -> Option<&ApiError> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ApiError>())
}

fn find_cli_exit(error: &Error) -> Option<&super::exit::CliExit> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<super::exit::CliExit>())
}

#[cfg(test)]
#[path = "../../tests/src/commands/output.rs"]
mod tests;
