use anyhow::Error;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    Daemon,
    Sandbox,
    Workspace,
    Operation,
    Exec,
}

impl Target {
    fn not_found(self) -> ErrorCode {
        match self {
            Self::Sandbox => ErrorCode::SandboxNotFound,
            Self::Workspace | Self::Exec => ErrorCode::WorkspaceNotFound,
            Self::Operation => ErrorCode::OperationNotFound,
            Self::Daemon => ErrorCode::DaemonAbsent,
        }
    }

    fn busy(self) -> ErrorCode {
        match self {
            Self::Sandbox => ErrorCode::SandboxBusy,
            Self::Workspace | Self::Exec => ErrorCode::WorkspaceCgroupBusy,
            _ => ErrorCode::DaemonBusy,
        }
    }

    fn timeout(self) -> ErrorCode {
        match self {
            Self::Exec => ErrorCode::ExecTimeout,
            _ => ErrorCode::OperationTimeout,
        }
    }
}

pub(super) struct Context<'a> {
    pub target: Target,
    pub sandbox: Option<&'a str>,
    pub workspace: Option<&'a str>,
    pub action: &'a str,
}

pub(super) fn from_internal(error: &Error, context: &Context<'_>) -> ApiError {
    let code = error_code(error, context);
    let mut api = ApiError::new(code, format!("{error:#}"));
    let mut details = serde_json::Map::new();
    if let Some(sandbox) = context.sandbox {
        details.insert("sandbox".into(), Value::String(sandbox.to_string()));
    }
    if let Some(workspace) = context.workspace {
        details.insert("workspace".into(), Value::String(workspace.to_string()));
    }
    if let Some(Value::Object(carried)) = crate::error::details_of(error) {
        for (key, value) in carried {
            details.entry(key).or_insert(value);
        }
    }
    if !details.is_empty() {
        api = api.with_details(Value::Object(details));
    }
    if let Some(hint) = hint(code, context.action) {
        api = api.with_hint(hint);
    }
    api
}

fn error_code(error: &Error, context: &Context<'_>) -> ErrorCode {
    let message = format!("{error:#}").to_ascii_lowercase();
    match crate::error::code_of(error) {
        crate::error::ErrorCode::InvalidRequest => ErrorCode::InvalidArgument,
        crate::error::ErrorCode::NotFound => context.target.not_found(),
        crate::error::ErrorCode::Conflict => conflict_code(&message, context.target),
        crate::error::ErrorCode::RateLimited => ErrorCode::RateLimited,
        crate::error::ErrorCode::QueueFull => ErrorCode::QueueFull,
        crate::error::ErrorCode::DaemonDraining => ErrorCode::DaemonDraining,
        crate::error::ErrorCode::PolicyDenied => ErrorCode::PolicyDenied,
        crate::error::ErrorCode::ProjectForbidden => ErrorCode::ProjectForbidden,
        crate::error::ErrorCode::Unsupported => ErrorCode::UnsupportedCapability,
        crate::error::ErrorCode::Timeout => context.target.timeout(),
        crate::error::ErrorCode::Cancelled => ErrorCode::OperationCancelled,
        crate::error::ErrorCode::CleanupIncomplete => ErrorCode::CleanupIncomplete,
        crate::error::ErrorCode::PluginUnavailable => ErrorCode::PluginUnavailable,
        crate::error::ErrorCode::CloneSourceBusy => ErrorCode::CloneSourceBusy,
        crate::error::ErrorCode::RuntimeVerificationFailed => ErrorCode::RuntimeVerificationFailed,
        crate::error::ErrorCode::NetworkPolicyInvalid => ErrorCode::NetworkPolicyInvalid,
        crate::error::ErrorCode::NetworkPolicyUnsupported => ErrorCode::NetworkPolicyUnsupported,
        crate::error::ErrorCode::NetworkPolicyApplyFailed => ErrorCode::NetworkPolicyApplyFailed,
        // The API surface presents every policy refusal - ceiling breaches
        // included - as POLICY_DENIED (403): the conformance fixture and
        // SDKs key on that single code. The internal code keeps the
        // specific ceiling reason for logs and policy unit tests.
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

fn conflict_code(message: &str, target: Target) -> ErrorCode {
    if message.contains("already exists") {
        return match target {
            Target::Sandbox => ErrorCode::SandboxAlreadyExists,
            _ => ErrorCode::WorkspaceAlreadyExists,
        };
    }
    if message.contains("already running") {
        return match target {
            Target::Sandbox => ErrorCode::SandboxAlreadyRunning,
            _ => ErrorCode::WorkspaceAlreadyRunning,
        };
    }
    if message.contains("is stopped") || message.contains("not running") {
        return ErrorCode::WorkspaceStopped;
    }
    if message.contains("paused") {
        return ErrorCode::WorkspacePaused;
    }
    if message.contains("capacity") {
        return match target {
            Target::Sandbox => ErrorCode::SandboxAtCapacity,
            _ => ErrorCode::WorkspaceAtCapacity,
        };
    }
    if message.contains("restart") {
        return ErrorCode::RestartRequired;
    }
    target.busy()
}

fn hint(code: ErrorCode, action: &str) -> Option<String> {
    match code {
        ErrorCode::WorkspaceStopped => Some("start the workspace or use ensure with wait".into()),
        ErrorCode::RestartRequired => {
            Some("retry with allow_restart=true to apply the change".into())
        }
        ErrorCode::SandboxNotFound | ErrorCode::WorkspaceNotFound => Some(format!(
            "check the name and list the target before calling {action}"
        )),
        ErrorCode::UnsupportedCapability => {
            Some("inspect GET /v1/daemon capabilities before using this feature".into())
        }
        ErrorCode::DaemonAbsent => Some("start the daemon with `enclave daemon start`".into()),
        ErrorCode::NetworkPolicyInvalid => {
            Some("the failing rule index is in details.rule; fix that rule and retry".into())
        }
        ErrorCode::CleanupIncomplete => {
            Some("run the doctor command in details.recovery to retry the release".into())
        }
        _ => None,
    }
}

pub(super) fn unsupported(message: &str) -> ApiError {
    ApiError::new(ErrorCode::UnsupportedCapability, message)
        .with_hint("inspect GET /v1/daemon capabilities")
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/error.rs"]
mod tests;
