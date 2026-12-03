use super::*;

#[test]
fn cleanup_failures_reach_the_client_with_recovery_details() {
    let error = crate::error::coded_detailed(
        crate::error::ErrorCode::CleanupIncomplete,
        "workspace 'app' destroy left resources behind",
        crate::workspace::recovery_details(&[crate::workspace::RetainedResource {
            resource: "cgroup".to_string(),
            detail: "busy".to_string(),
        }]),
    );
    let api = from_internal(
        &error,
        &Context {
            target: Target::Workspace,
            sandbox: Some("demo"),
            workspace: Some("app"),
            action: "workspace.destroy",
        },
    );
    assert_eq!(api.code, ErrorCode::CleanupIncomplete);
    assert_eq!(api.details["sandbox"], "demo");
    assert_eq!(api.details["workspace"], "app");
    assert_eq!(api.details["recovery"]["residual"][0]["resource"], "cgroup");
    assert_eq!(
        api.details["recovery"]["doctor"],
        "enclave doctor --repair"
    );
    assert!(api.hint.as_deref().unwrap_or_default().contains("recovery"));
}

#[test]
fn plain_errors_keep_only_the_request_context() {
    let error = crate::error::coded(crate::error::ErrorCode::Conflict, "busy");
    let api = from_internal(
        &error,
        &Context {
            target: Target::Workspace,
            sandbox: Some("demo"),
            workspace: None,
            action: "workspace.start",
        },
    );
    assert_eq!(api.details.get("recovery"), None);
    assert_eq!(api.details["sandbox"], "demo");
}
