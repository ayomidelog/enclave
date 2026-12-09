use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    _body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Operations => {
            let limit = request.query_u64("limit").unwrap_or(100).clamp(1, 1000) as usize;
            operations::list(
                &env.config.state_dir,
                limit,
                request.query.get("kind").map(String::as_str),
                request.query.get("state").map(String::as_str),
                request.query.get("target").map(String::as_str),
                &crate::project::current(),
            )
        }
        Route::Operation(id) => {
            operations::get(&env.config.state_dir, id, &crate::project::current())
        }
        Route::OperationLogs(id) => {
            operations::logs(&env.config.state_dir, id, &crate::project::current())
        }
        Route::OperationWait(id) => {
            let timeout = request.query_u64("timeout_ms").unwrap_or(30_000);
            let timeout = Duration::from_millis(timeout.clamp(1, 300_000));
            operations::wait(
                &env.config.state_dir,
                id,
                timeout,
                &crate::project::current(),
                &env.services.active_operations,
                env.stream,
            )
        }
        Route::CancelOperation(id) => operations::cancel(
            &env.config.state_dir,
            id,
            &env.services.active_operations,
            &crate::project::current(),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
