use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_response(
    route: &routes::Route,
    request: &HttpRequest,
    body: &Value,
    stream: &UnixStream,
    config: &DaemonConfig,
    services: &DaemonServices,
    shutdown: &Arc<AtomicBool>,
    operation_id: &str,
    project: String,
    peer_uid: u32,
) -> Result<(u16, Value, bool), ApiError> {
    let env = handlers::Env {
        config,
        shutdown,
        services,
        stream: Some(stream),
        peer_uid,
    };

    let build = || -> Result<(u16, Value), ApiError> {
        if route.is_mutating() {
            events::operation_started(
                &services.events,
                operation_id,
                route.operation_kind(),
                route.sandbox(),
                route.workspace(),
            );
        }
        let phase_observer = route.is_mutating().then(|| {
            let broker = Arc::clone(&services.events);
            let operation_id = operation_id.to_string();
            let kind = route.operation_kind();
            let sandbox = route.sandbox().map(str::to_string);
            let workspace = route.workspace().map(str::to_string);
            Rc::new(move |phase: &str| {
                events::operation_phase(
                    &broker,
                    &operation_id,
                    kind,
                    sandbox.as_deref(),
                    workspace.as_deref(),
                    phase,
                );
            }) as operation::PhaseObserver
        });
        let executed = operation::with_phase_observer(phase_observer, || {
            handlers::execute(route, request, body, &env)
        });
        let (envelope, result, error_code) = match executed {
            Ok(data) => {
                let result = operation_result(&data);
                (
                    Envelope::success(operation_id.to_string(), data),
                    Some(result),
                    None,
                )
            }
            Err(error) => {
                let code = error.code.as_str().to_string();
                tracing::error!(
                    error_code = code.as_str(),
                    "request failed: {}",
                    error.message.as_str()
                );
                (
                    Envelope::failure(operation_id.to_string(), error),
                    None,
                    Some(code),
                )
            }
        };
        if route.is_mutating() {
            let _ = crate::operation::record_outcome(
                &config.state_dir,
                &crate::project::current(),
                operation_id,
                result,
                error_code.as_deref(),
            );
        }
        let status = envelope.error.as_ref().map(ApiError::status).unwrap_or(200);
        let value = serde_json::to_value(&envelope).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to serialize response envelope: {error}"),
            )
        })?;
        Ok((status, value))
    };

    match request.header(enclave_protocol::version::IDEMPOTENCY_HEADER) {
        Some(key) if route.is_mutating() => {
            let fingerprint = idempotency::fingerprint(
                &project,
                request.method.as_str(),
                &request.target,
                &request.body,
            );
            idempotency::execute(
                &config.state_dir,
                &idempotency::Request {
                    uid: peer_uid,
                    project: &project,
                    method: request.method.as_str(),
                    path: &request.target,
                    key,
                    fingerprint: &fingerprint,
                },
                build,
            )
            .map(|outcome| (outcome.status, outcome.body, outcome.replayed))
        }
        _ => build().map(|(status, value)| (status, value, false)),
    }
}
