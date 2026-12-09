use super::*;

pub(super) fn execute(
    route: &Route,
    _request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::PolicyGet => env.call(Target::Daemon, None, None, "policy.get", json!({})),
        Route::PolicyAllow => env.call(Target::Daemon, None, None, "policy.allow", body.clone()),
        Route::PolicyDeny => env.call(Target::Daemon, None, None, "policy.deny", body.clone()),
        Route::PolicyClear => env.call(Target::Daemon, None, None, "policy.clear", body.clone()),
        Route::PolicySetDefault => env.call(
            Target::Daemon,
            None,
            None,
            "policy.set_default",
            body.clone(),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
