use super::*;

pub(crate) fn serve_file(
    route: &routes::Route,
    request: &HttpRequest,
    stream: &mut UnixStream,
    config: &DaemonConfig,
    operation_id: &str,
) -> Option<Processed> {
    if request.method == Method::Get
        && matches!(
            route,
            routes::Route::WorkspaceAction(_, _, routes::WorkspaceAction::Files)
        )
    {
        let Some(sandbox) = route.sandbox() else {
            return Some(Processed::Buffered(failure(
                operation_id.to_string(),
                ApiError::new(ErrorCode::Internal, "file route without a sandbox"),
            )));
        };
        let Some(workspace) = route.workspace() else {
            return Some(Processed::Buffered(failure(
                operation_id.to_string(),
                ApiError::new(ErrorCode::Internal, "file route without a workspace"),
            )));
        };
        return Some(
            match files::send_file(stream, request, sandbox, workspace, &config.state_dir) {
                Ok(()) => Processed::Streamed,
                Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
            },
        );
    }
    None
}
