use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    _body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::ExecStream(_, _) => Err(error::unsupported(
            "the exec stream must be handled by the upgrade path",
        )),
        Route::FileStream(_, _) | Route::LogStream(_, _) | Route::StatsStream(_, _) => Err(
            error::unsupported("framed streams must be handled by the upgrade path"),
        ),
        Route::WorkspaceNetworkLogStream(_, _) | Route::NetworkLogStream => Err(
            error::unsupported("framed streams must be handled by the upgrade path"),
        ),
        Route::SnapshotArchiveStream(_, _, _) => Err(error::unsupported(
            "the snapshot archive stream must be handled by the upgrade path",
        )),
        Route::SnapshotImportStream(sandbox, workspace) => {
            super::super::framed::snapshot_import(request, env.config, sandbox, workspace)
        }
        Route::Events => Err(error::unsupported(
            "the event stream is not available in this build",
        )),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
