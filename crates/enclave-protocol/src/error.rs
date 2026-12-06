use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

macro_rules! error_codes {
    ($( $variant:ident => ($wire:literal, $status:literal, $retryable:literal, $exit:literal, $category:ident) ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum ErrorCode {
            $(#[serde(rename = $wire)] $variant,)+
        }

        impl ErrorCode {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }

            pub fn http_status(self) -> u16 {
                match self {
                    $(Self::$variant => $status),+
                }
            }

            pub fn retryable(self) -> bool {
                match self {
                    $(Self::$variant => $retryable),+
                }
            }

            pub fn cli_exit_code(self) -> i32 {
                match self {
                    $(Self::$variant => $exit),+
                }
            }

            pub fn category(self) -> ErrorCategory {
                match self {
                    $(Self::$variant => ErrorCategory::$category),+
                }
            }
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Daemon,
    Auth,
    Sandbox,
    Workspace,
    Exec,
    Files,
    Operation,
    Request,
    Template,
    Network,
    Plugin,
    Project,
    Internal,
}

error_codes! {
    DaemonAbsent => ("DAEMON_ABSENT", 503, true, 3, Daemon),
    DaemonStarting => ("DAEMON_STARTING", 503, true, 3, Daemon),
    DaemonBusy => ("DAEMON_BUSY", 503, true, 3, Daemon),
    DaemonDraining => ("DAEMON_DRAINING", 503, false, 3, Daemon),
    DaemonWedged => ("DAEMON_WEDGED", 503, false, 1, Daemon),
    StateLockHeld => ("STATE_LOCK_HELD", 409, true, 3, Daemon),
    QueueFull => ("QUEUE_FULL", 429, true, 3, Daemon),
    RateLimited => ("RATE_LIMITED", 429, true, 3, Daemon),
    PermissionDenied => ("PERMISSION_DENIED", 403, false, 6, Auth),
    Unauthenticated => ("UNAUTHENTICATED", 401, false, 6, Auth),
    PolicyDenied => ("POLICY_DENIED", 403, false, 6, Auth),
    ProjectForbidden => ("PROJECT_FORBIDDEN", 403, false, 6, Auth),
    SandboxNotFound => ("SANDBOX_NOT_FOUND", 404, false, 4, Sandbox),
    SandboxAlreadyExists => ("SANDBOX_ALREADY_EXISTS", 409, false, 5, Sandbox),
    SandboxAlreadyRunning => ("SANDBOX_ALREADY_RUNNING", 409, false, 5, Sandbox),
    SandboxNotRunning => ("SANDBOX_NOT_RUNNING", 409, false, 5, Sandbox),
    SandboxBusy => ("SANDBOX_BUSY", 409, true, 3, Sandbox),
    SandboxAtCapacity => ("SANDBOX_AT_CAPACITY", 409, true, 3, Sandbox),
    WorkspaceNotFound => ("WORKSPACE_NOT_FOUND", 404, false, 4, Workspace),
    WorkspaceAlreadyExists => ("WORKSPACE_ALREADY_EXISTS", 409, false, 5, Workspace),
    WorkspaceAlreadyRunning => ("WORKSPACE_ALREADY_RUNNING", 409, false, 5, Workspace),
    WorkspaceStopped => ("WORKSPACE_STOPPED", 409, false, 5, Workspace),
    WorkspaceStarting => ("WORKSPACE_STARTING", 409, true, 3, Workspace),
    WorkspaceStopping => ("WORKSPACE_STOPPING", 409, true, 3, Workspace),
    WorkspacePaused => ("WORKSPACE_PAUSED", 409, false, 5, Workspace),
    WorkspaceAtCapacity => ("WORKSPACE_AT_CAPACITY", 409, true, 3, Workspace),
    WorkspaceQuotaTooSmall => ("WORKSPACE_QUOTA_TOO_SMALL", 422, false, 1, Workspace),
    WorkspaceCgroupBusy => ("WORKSPACE_CGROUP_BUSY", 409, true, 3, Workspace),
    RestartRequired => ("RESTART_REQUIRED", 409, false, 5, Workspace),
    ExecTimeout => ("EXEC_TIMEOUT", 504, false, 7, Exec),
    ExecCancelled => ("EXEC_CANCELLED", 499, false, 1, Exec),
    ExecOutputLimit => ("EXEC_OUTPUT_LIMIT", 413, false, 1, Exec),
    ProcessNotFound => ("PROCESS_NOT_FOUND", 404, false, 4, Exec),
    InvalidCwd => ("INVALID_CWD", 400, false, 2, Exec),
    InvalidSignal => ("INVALID_SIGNAL", 400, false, 2, Exec),
    PathNotFound => ("PATH_NOT_FOUND", 404, false, 4, Files),
    PathExists => ("PATH_EXISTS", 409, false, 5, Files),
    PathNotAllowed => ("PATH_NOT_ALLOWED", 403, false, 6, Files),
    NotADirectory => ("NOT_A_DIRECTORY", 400, false, 2, Files),
    DiskQuotaExceeded => ("DISK_QUOTA_EXCEEDED", 507, false, 1, Files),
    OperationNotFound => ("OPERATION_NOT_FOUND", 404, false, 4, Operation),
    OperationTimeout => ("OPERATION_TIMEOUT", 504, false, 7, Operation),
    OperationDeclined => ("OPERATION_DECLINED", 412, false, 8, Operation),
    OperationInProgress => ("OPERATION_IN_PROGRESS", 409, true, 3, Operation),
    OperationCancelled => ("OPERATION_CANCELLED", 499, false, 1, Operation),
    IdempotencyConflict => ("IDEMPOTENCY_CONFLICT", 409, false, 5, Operation),
    InvalidArgument => ("INVALID_ARGUMENT", 400, false, 2, Request),
    UnsupportedCapability => ("UNSUPPORTED_CAPABILITY", 501, false, 1, Request),
    UnsupportedSchemaVersion => ("UNSUPPORTED_SCHEMA_VERSION", 400, false, 1, Request),
    PayloadTooLarge => ("PAYLOAD_TOO_LARGE", 413, false, 2, Request),
    TemplateNotFound => ("TEMPLATE_NOT_FOUND", 404, false, 4, Template),
    SnapshotNotFound => ("SNAPSHOT_NOT_FOUND", 404, false, 4, Template),
    SnapshotInUse => ("SNAPSHOT_IN_USE", 409, false, 5, Template),
    CloneSourceBusy => ("CLONE_SOURCE_BUSY", 409, true, 3, Template),
    NetworkPolicyInvalid => ("NETWORK_POLICY_INVALID", 400, false, 2, Network),
    NetworkPolicyUnsupported => ("NETWORK_POLICY_UNSUPPORTED", 501, false, 1, Network),
    NetworkPolicyApplyFailed => ("NETWORK_POLICY_APPLY_FAILED", 500, false, 1, Network),
    NetworkCeilingExceeded => ("NETWORK_CEILING_EXCEEDED", 400, false, 2, Network),
    NetworkListNotFound => ("NETWORK_LIST_NOT_FOUND", 404, false, 4, Network),
    NetworkListFetchFailed => ("NETWORK_LIST_FETCH_FAILED", 502, true, 3, Network),
    NetworkListDigestMismatch => ("NETWORK_LIST_DIGEST_MISMATCH", 422, false, 2, Network),
    NetworkListConfirmationRequired => ("NETWORK_LIST_CONFIRMATION_REQUIRED", 409, false, 5, Network),
    NetworkCaUnavailable => ("NETWORK_CA_UNAVAILABLE", 503, true, 3, Network),
    NetworkModeForbidden => ("NETWORK_MODE_FORBIDDEN", 403, false, 6, Network),
    NetworkEnforcerUnavailable => ("NETWORK_ENFORCER_UNAVAILABLE", 503, true, 3, Network),
    PluginUnavailable => ("PLUGIN_UNAVAILABLE", 503, true, 3, Plugin),
    ProjectBusy => ("PROJECT_BUSY", 409, true, 3, Project),
    RuntimeVerificationFailed => ("RUNTIME_VERIFICATION_FAILED", 500, false, 1, Daemon),
    StreamInterrupted => ("STREAM_INTERRUPTED", 503, true, 3, Request),
    CleanupIncomplete => ("CLEANUP_INCOMPLETE", 500, false, 9, Internal),
    Internal => ("INTERNAL", 500, false, 1, Internal),
}

impl ErrorCode {
    pub fn is_retryable(self) -> bool {
        self.retryable()
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_and_exit_codes_are_stable() {
        assert_eq!(ErrorCode::WorkspaceStopped.as_str(), "WORKSPACE_STOPPED");
        assert_eq!(ErrorCode::WorkspaceStopped.http_status(), 409);
        assert_eq!(ErrorCode::WorkspaceStopped.cli_exit_code(), 5);
        assert_eq!(ErrorCode::ExecTimeout.cli_exit_code(), 7);
        assert_eq!(ErrorCode::OperationDeclined.cli_exit_code(), 8);
        assert_eq!(ErrorCode::CleanupIncomplete.cli_exit_code(), 9);
        assert_eq!(ErrorCode::PolicyDenied.category(), ErrorCategory::Auth);
    }

    #[test]
    fn every_code_round_trips_through_json() {
        for code in ErrorCode::ALL {
            let encoded = serde_json::to_string(code).expect("serialize error code");
            let decoded: ErrorCode =
                serde_json::from_str(&encoded).expect("deserialize error code");
            assert_eq!(*code, decoded);
        }
    }
}
