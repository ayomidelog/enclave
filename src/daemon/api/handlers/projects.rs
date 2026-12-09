use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Projects => super::super::projects::list(env),
        Route::CreateProject => super::super::projects::create(body, env),
        Route::Project(name) => super::super::projects::get(name, env),
        Route::ProjectShutdown => super::super::project_shutdown::shutdown(request, body, env),
        Route::ProjectRemove(name) => super::super::projects::remove(name, env),
        Route::ProjectRole(name, uid) => match request.method {
            enclave_protocol::http::Method::Delete => {
                super::super::projects::remove_role(name, *uid, env)
            }
            _ => super::super::projects::set_role(name, *uid, body, env),
        },
        Route::ProjectUsage(name) => super::super::projects::usage(name, env),
        Route::ProjectUsageHistory(name) => {
            super::super::projects::usage_history(name, request, env)
        }
        Route::ProjectCeilingGet(name) => super::super::projects::get_ceiling(name, env),
        Route::ProjectCeilingSet(name) => super::super::projects::set_ceiling(name, body, env),
        Route::Up => super::super::project::up(body, env),
        Route::Down => super::super::project::down(body, env),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
