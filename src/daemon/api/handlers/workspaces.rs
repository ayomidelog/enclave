use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::CreateWorkspace(sandbox) => env.call(
            Target::Workspace,
            Some(sandbox),
            body.get("name").and_then(Value::as_str),
            "workspace.create",
            with_identity(body, "sandbox_id", sandbox, &[]),
        ),
        Route::Workspace(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::EnsureWorkspace(sandbox, workspace) => {
            ensure::workspace(sandbox, workspace, body, env)
        }
        Route::DeleteWorkspace(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.destroy",
            with_identity(body, "sandbox", sandbox, &[("workspace", workspace)]),
        ),
        Route::WorkspaceAction(sandbox, workspace, action) => {
            workspace_action(sandbox, workspace, action.clone(), request, body, env)
        }
        Route::SnapshotVerify(sandbox, workspace, name) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.verify",
            json!({ "sandbox": sandbox, "workspace": workspace, "snapshot": name }),
        ),
        Route::WorkspaceRuntime(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.runtime",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::SnapshotDiff(sandbox, workspace) => {
            let from = request
                .query
                .get("a")
                .map(String::as_str)
                .unwrap_or_default();
            let to = request
                .query
                .get("b")
                .map(String::as_str)
                .unwrap_or_default();
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.snapshot.diff",
                json!({ "sandbox": sandbox, "workspace": workspace, "from": from, "to": to }),
            )
        }
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
