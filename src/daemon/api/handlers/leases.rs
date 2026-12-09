use super::*;

pub(super) fn execute(
    route: &Route,
    _request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Leases => super::super::leases::list(env),
        Route::AcquireLease => super::super::leases::acquire(body, env),
        Route::Lease(id) => super::super::leases::get(id, env),
        Route::ReleaseLease(id) => super::super::leases::release(id, env),
        Route::RenewLease(id) => super::super::leases::renew(id, body, env),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
