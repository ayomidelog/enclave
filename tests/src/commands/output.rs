use super::*;
use crate::commands::exit::{CliExit, EXIT_INVALID_INPUT, EXIT_IO, EXIT_TOKEN_EXISTS};

#[test]
fn exit_codes_follow_the_stable_table() {
    let api = |code| anyhow::Error::new(ApiError::new(code, "x"));
    assert_eq!(process_exit_code(&api(ErrorCode::WorkspaceNotFound)), 4);
    assert_eq!(process_exit_code(&api(ErrorCode::WorkspaceAlreadyExists)), 5);
    assert_eq!(process_exit_code(&api(ErrorCode::PolicyDenied)), 6);
    assert_eq!(process_exit_code(&api(ErrorCode::ExecTimeout)), 7);
    assert_eq!(process_exit_code(&api(ErrorCode::OperationDeclined)), 8);
    assert_eq!(process_exit_code(&api(ErrorCode::CleanupIncomplete)), 9);
    assert_eq!(process_exit_code(&api(ErrorCode::WorkspaceStarting)), 3);
    assert_eq!(process_exit_code(&api(ErrorCode::InvalidArgument)), 2);
    assert_eq!(process_exit_code(&api(ErrorCode::Internal)), 1);
}

#[test]
fn local_outcomes_map_to_the_same_table() {
    assert_eq!(
        process_exit_code(&CliExit::error(EXIT_TOKEN_EXISTS, "stored")),
        5
    );
    assert_eq!(
        process_exit_code(&CliExit::error(EXIT_INVALID_INPUT, "bad")),
        2
    );
    assert_eq!(process_exit_code(&CliExit::error(EXIT_IO, "io")), 1);
    assert_eq!(
        process_exit_code(&crate::error::coded(
            crate::error::ErrorCode::CleanupIncomplete,
            "left behind"
        )),
        9
    );
    assert_eq!(
        process_exit_code(&anyhow::anyhow!("plain failure")),
        1
    );
}

#[test]
fn local_resolution_errors_name_their_resource() {
    let missing_workspace = crate::error::coded_detailed(
        crate::error::ErrorCode::NotFound,
        "workspace 'w' not found",
        serde_json::json!({ "resource": "workspace" }),
    );
    assert_eq!(
        resolve_code(&missing_workspace),
        ErrorCode::WorkspaceNotFound
    );
    let missing_sandbox = crate::error::coded_detailed(
        crate::error::ErrorCode::NotFound,
        "sandbox 's' not found",
        serde_json::json!({ "resource": "sandbox" }),
    );
    assert_eq!(resolve_code(&missing_sandbox), ErrorCode::SandboxNotFound);
    let ambiguous = crate::error::coded_detailed(
        crate::error::ErrorCode::Conflict,
        "ambiguous",
        serde_json::json!({ "conflict": "ambiguous" }),
    );
    assert_eq!(resolve_code(&ambiguous), ErrorCode::InvalidArgument);
    assert_eq!(process_exit_code(&ambiguous), 2);
}
