use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    _body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Audit => {
            let since = request.query_u64("since");
            let actor = request
                .query_u64("actor")
                .map(|value| {
                    u32::try_from(value).map_err(|_| {
                        ApiError::new(
                            ErrorCode::InvalidArgument,
                            "audit actor must be a 32-bit uid",
                        )
                    })
                })
                .transpose()?;
            let entries = env
                .services
                .audit
                .list(
                    since,
                    request.query.get("action").map(String::as_str),
                    actor,
                    request.query.get("operation_id").map(String::as_str),
                    &crate::project::current(),
                )
                .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
            serde_json::to_value(entries).map_err(internal)
        }
        Route::AuditVerify => { env.services.audit.verify(&crate::project::current()) }
            .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))
            .and_then(|report| serde_json::to_value(report).map_err(internal)),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
