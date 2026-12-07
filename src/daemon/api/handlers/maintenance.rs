use super::*;

pub(super) fn execute(
    route: &Route,
    _request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::RegistryRepair => {
            env.call(Target::Daemon, None, None, "registry.repair", body.clone())
        }
        Route::SandboxWipe => env.call(Target::Sandbox, None, None, "sandbox.wipe", body.clone()),
        Route::WorkspaceWipe => env.call(
            Target::Workspace,
            None,
            None,
            "workspace.wipe",
            body.clone(),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
