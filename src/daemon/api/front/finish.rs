use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_outcome(
    route: &routes::Route,
    request: &HttpRequest,
    services: &DaemonServices,
    operation_id: &str,
    target_label: &str,
    peer_uid: u32,
    remote: bool,
    outcome: &Result<(u16, Value, bool), ApiError>,
) {
    if route.is_mutating() {
        if let Ok((_, value, replayed)) = &outcome {
            if !replayed {
                let code = value
                    .get("error")
                    .and_then(|error| error.get("code"))
                    .and_then(Value::as_str);
                let result = if code.is_some() {
                    "failed"
                } else {
                    "succeeded"
                };
                if let Err(error) = services.audit.append(NewEntry {
                    actor_uid: peer_uid,
                    actor_gid: operation::peer().map(|(gid, _)| gid),
                    client: request.header(CLIENT_HEADER),
                    connection: operation::connection(),
                    action: route.operation_kind(),
                    target: target_label,
                    operation_id: Some(operation_id),
                    result,
                    error_code: code,
                    details: audit_details(request, remote),
                }) {
                    tracing::warn!("failed to append audit entry: {error:#}");
                }
            }
        }
    }
}

pub(crate) fn finish_response(
    route: &routes::Route,
    body: &Value,
    config: &DaemonConfig,
    services: &DaemonServices,
    stream: &mut UnixStream,
    operation_id: String,
    outcome: Result<(u16, Value, bool), ApiError>,
) -> Processed {
    let mut connection_bound = false;
    if matches!(route, routes::Route::AcquireLease)
        && body
            .get("bind")
            .or_else(|| body.get("connection_bound"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        if let Ok((_, value, replayed)) = &outcome {
            if !replayed {
                if let Some(lease_id) = value
                    .pointer("/data/lease_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    match stream.try_clone() {
                        Ok(monitor) => {
                            leases::spawn_connection_monitor(
                                config.clone(),
                                services.clone(),
                                lease_id,
                                monitor,
                            );
                            connection_bound = true;
                        }
                        Err(error) => {
                            tracing::warn!("failed to retain connection-bound lease: {error}");
                        }
                    }
                }
            }
        }
    }

    match outcome {
        Ok((status, value, _)) => match serde_json::to_vec(&value) {
            Ok(body) => {
                let response = HttpResponse::json(status, body);
                Processed::Buffered(if connection_bound {
                    response.keep_alive()
                } else {
                    response
                })
            }
            Err(error) => Processed::Buffered(failure(
                operation_id,
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to encode response envelope: {error}"),
                ),
            )),
        },
        Err(error) => Processed::Buffered(failure(operation_id, error)),
    }
}
