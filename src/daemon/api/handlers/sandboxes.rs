use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Sandboxes => env.call(Target::Sandbox, None, None, "sandbox.list", json!({})),
        Route::CreateSandbox => env.call(
            Target::Sandbox,
            body.get("name").and_then(Value::as_str),
            None,
            "sandbox.create",
            body.clone(),
        ),
        Route::SandboxStats(sandbox) => super::super::stats::sandbox(env, sandbox),
        Route::SandboxServices(sandbox) => super::super::stats::services(env, sandbox),
        Route::MeshLinks(sandbox) => super::super::mesh::list(sandbox, env),
        Route::MeshLinkCreate(sandbox) => super::super::mesh::create(sandbox, body, env),
        Route::MeshLinkDelete(sandbox) => super::super::mesh::delete(sandbox, request, env),
        Route::SandboxWait(sandbox) => wait_sandbox(sandbox, request, env),
        Route::Sandbox(sandbox) => env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.status",
            json!({ "sandbox": sandbox }),
        ),
        Route::EnsureSandbox(sandbox) => ensure::sandbox(route, sandbox, body, env),
        Route::DeleteSandbox(sandbox) => env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.destroy",
            with_identity(body, "sandbox", sandbox, &[]),
        ),
        Route::SandboxAction(sandbox, action) => sandbox_action(route, sandbox, *action, body, env),
        Route::Workspaces(sandbox) => env.call(
            Target::Workspace,
            Some(sandbox),
            None,
            "workspace.list",
            json!({ "sandbox_id": sandbox }),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
