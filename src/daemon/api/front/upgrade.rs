use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_stream(
    route: &routes::Route,
    request: &HttpRequest,
    body: &Value,
    stream: &mut UnixStream,
    config: &DaemonConfig,
    services: &DaemonServices,
    operation_id: &str,
    peer_uid: u32,
) -> Option<Processed> {
    let streamed = match &route {
        routes::Route::FileUploadStream(sandbox, workspace) => Some(framed::file_upload(
            stream,
            request,
            config,
            operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::FileStream(sandbox, workspace) => Some(framed::file(
            stream,
            request,
            config,
            operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::LogStream(sandbox, workspace) => Some(framed::logs(
            stream,
            request,
            config,
            operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::StatsStream(sandbox, workspace) => Some(framed::stats(
            stream,
            request,
            config,
            services,
            operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::SnapshotArchiveStream(sandbox, workspace, snapshot) => {
            Some(framed::snapshot_archive(
                stream,
                request,
                config,
                operation_id,
                sandbox,
                workspace,
                snapshot,
            ))
        }
        routes::Route::WorkspaceNetworkLogStream(sandbox, workspace) => Some(framed::network_log(
            stream,
            request,
            config,
            operation_id,
            Some(sandbox),
            Some(workspace),
        )),
        routes::Route::NetworkLogStream => Some(framed::network_log(
            stream,
            request,
            config,
            operation_id,
            request.query.get("sandbox").map(String::as_str),
            request.query.get("workspace").map(String::as_str),
        )),
        _ => None,
    };
    if let Some(outcome) = streamed {
        return Some(match outcome {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
        });
    }

    if let routes::Route::ExecStream(sandbox, workspace) = &route {
        let stream_request = exec_stream::StreamRequest {
            config,
            services,
            sandbox,
            workspace,
            body,
            operation_id,
            peer_uid,
            peer: operation::peer(),
            connection: operation::connection(),
            client: request.header(CLIENT_HEADER).map(str::to_string),
        };
        return Some(
            match exec_stream::upgrade(stream, request, stream_request) {
                Ok(()) => Processed::Streamed,
                Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
            },
        );
    }

    if matches!(route, routes::Route::Events) {
        if let Err(error) = stream::stream(stream, request, &services.events) {
            tracing::warn!("event stream ended: {error}");
        }
        return Some(Processed::Streamed);
    }
    None
}
