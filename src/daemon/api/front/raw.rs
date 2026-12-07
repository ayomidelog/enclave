use super::*;

pub(crate) fn serve_raw(
    route: &routes::Route,
    request: &HttpRequest,
    config: &DaemonConfig,
    services: &DaemonServices,
    stream: &mut UnixStream,
    operation_id: &str,
) -> Option<Processed> {
    if matches!(route, routes::Route::AuditExport) {
        return Some(match audit::export(stream, request, services) {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
        });
    }

    if matches!(route, routes::Route::NetworkReport)
        && request
            .query
            .get("format")
            .is_some_and(|format| format == "csv")
    {
        return Some(
            match network::report_csv(&config.state_dir, &request.query) {
                Ok(body) => {
                    use std::io::Write;
                    let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                    match stream
                        .write_all(header.as_bytes())
                        .and_then(|_| stream.write_all(&body))
                        .and_then(|_| stream.flush())
                    {
                        Ok(()) => Processed::Streamed,
                        Err(error) => Processed::Buffered(failure(
                            operation_id.to_string(),
                            ApiError::new(ErrorCode::Internal, error.to_string()),
                        )),
                    }
                }
                Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
            },
        );
    }

    if matches!(route, routes::Route::Metrics) {
        return Some(match metrics::scrape(config, services) {
            Ok(body) => Processed::Buffered(HttpResponse {
                status: 200,
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                body,
                keep_alive: false,
            }),
            Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
        });
    }
    None
}
