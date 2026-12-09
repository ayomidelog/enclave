use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::DaemonInfo => daemon_info(env),
        Route::Drain => drain(env, body),
        Route::DaemonStop => daemon_stop(env),
        Route::LogLevel => {
            let filter = body
                .get("filter")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'filter'"))?;
            crate::logging::set_filter(filter)
                .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
            Ok(json!({ "filter": filter }))
        }
        Route::Stats => super::super::stats::list(request, env),
        Route::Metrics => Err(error::unsupported("metrics are served by the scrape path")),
        Route::AuditExport => Err(error::unsupported(
            "audit export is served by the raw response path",
        )),
        Route::Health => health_report(env),
        Route::StartupReport => serde_json::to_value(&env.services.startup_report)
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string())),
        Route::WaitReady => wait_ready(request, env),
        Route::HealthLive => Ok(json!({ "status": "pass" })),
        Route::HealthReady => {
            if draining(env) {
                return Err(draining_error());
            }
            env.call(Target::Daemon, None, None, "ping", json!({}))?;
            Ok(json!({ "status": "pass" }))
        }
        Route::DetailedHealth => health_report(env),
        Route::Preflight => {
            let checks = crate::doctor::preflight(&env.config.state_dir, &env.config.socket_path);
            let ok = !crate::doctor::failed(&checks);
            Ok(json!({ "ok": ok, "checks": checks }))
        }
        Route::Doctor => {
            let repair = body.get("repair").and_then(Value::as_bool).unwrap_or(false);
            env.call(
                Target::Daemon,
                None,
                None,
                if repair {
                    "daemon.doctor.repair"
                } else {
                    "daemon.doctor"
                },
                json!({}),
            )
        }
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
