use super::*;

pub(super) fn execute(
    route: &Route,
    _request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::ProcessesAll => env.call(Target::Daemon, None, None, "process.list", json!({})),
        Route::WorkspacesAll => {
            env.call(Target::Workspace, None, None, "workspace.list", json!({}))
        }
        Route::StartMany => env.call(
            Target::Workspace,
            None,
            None,
            "workspace.start_many",
            body.clone(),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
