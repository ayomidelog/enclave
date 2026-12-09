use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_async(
    route: &routes::Route,
    request: &HttpRequest,
    body: &Value,
    project: &str,
    operation_id: &str,
    target_label: &str,
    peer_uid: u32,
    config: &DaemonConfig,
    services: &DaemonServices,
    shutdown: &Arc<AtomicBool>,
) -> Processed {
    if !route.supports_async() {
        return Processed::Buffered(failure(
            operation_id.to_string(),
            ApiError::new(
                ErrorCode::InvalidArgument,
                "async is only supported for mutating lifecycle routes",
            ),
        ));
    }
    let request_for_background = background::Request {
        route: route.clone(),
        http: request.clone(),
        body: body.clone(),
        project: project.to_string(),
        operation_id: operation_id.to_string(),
        target: target_label.to_string(),
        peer_uid,
        peer: operation::peer(),
        connection: operation::connection(),
    };
    let spawn = || -> Result<(u16, Value), ApiError> {
        let operation = background::spawn(request_for_background, config, services, shutdown)?;
        let envelope = Envelope::success(operation_id.to_string(), operation);
        let value = serde_json::to_value(&envelope).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to serialize response envelope: {error}"),
            )
        })?;
        Ok((202, value))
    };
    let outcome = match request.header(enclave_protocol::version::IDEMPOTENCY_HEADER) {
        Some(key) => {
            let fingerprint = idempotency::fingerprint(
                project,
                request.method.as_str(),
                &request.target,
                &request.body,
            );
            idempotency::execute(
                &config.state_dir,
                &idempotency::Request {
                    uid: peer_uid,
                    project,
                    method: request.method.as_str(),
                    path: &request.target,
                    key,
                    fingerprint: &fingerprint,
                },
                spawn,
            )
            .map(|outcome| (outcome.status, outcome.body))
        }
        None => spawn(),
    };
    match outcome {
        Ok((status, value)) => match serde_json::to_vec(&value) {
            Ok(body) => Processed::Buffered(HttpResponse::json(status, body)),
            Err(error) => Processed::Buffered(failure(
                operation_id.to_string(),
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to encode response envelope: {error}"),
                ),
            )),
        },
        Err(error) => Processed::Buffered(failure(operation_id.to_string(), error)),
    }
}
