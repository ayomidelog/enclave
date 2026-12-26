use super::*;

pub(super) fn health_report(env: &Env<'_>) -> Result<Value, ApiError> {
    let draining = draining(env);
    let project = crate::project::current();
    let active = env
        .services
        .active_operations
        .in_flight()
        .into_iter()
        .filter(|operation| {
            project == crate::project::DEFAULT_PROJECT || operation.project == project
        })
        .collect::<Vec<_>>();
    // The wedge signal is about operations that block reconciliation. A
    // stream runs as long as its command does and no longer blocks the
    // reconciler, so its age alone says nothing about a wedge.
    let oldest = active
        .iter()
        .filter(|operation| !operation.is_stream())
        .map(crate::daemon::active_operations::ActiveOperation::elapsed)
        .max();
    let wedge_threshold = Duration::from_secs(30 * 60);
    let stalled = oldest.is_some_and(|age| age > wedge_threshold);

    let mut checks = vec![
        json!({ "name": "state_lock", "status": "pass" }),
        json!({
            "name": "socket",
            "status": if env.config.socket_path.exists() { "pass" } else { "fail" }
        }),
        json!({
            "name": "cgroup_v2",
            "status": if crate::doctor::cgroup_v2_available() { "pass" } else { "warn" }
        }),
    ];
    let disk_threshold = 2 * 1024 * 1024 * 1024_u64;
    checks.push(match crate::fsutil::free_bytes(&env.config.state_dir) {
        Ok(free) => json!({
            "name": "disk_space",
            "status": if free < disk_threshold / 4 {
                "fail"
            } else if free < disk_threshold {
                "warn"
            } else {
                "pass"
            },
            "free_bytes": free,
            "threshold_bytes": disk_threshold
        }),
        Err(error) => json!({
            "name": "disk_space",
            "status": "warn",
            "error": format!("{error:#}")
        }),
    });
    checks.push(json!({
        "name": "active_operations",
        "status": "pass",
        "count": active.len()
    }));
    let reconcile_lag = env.services.reconciler.lag_ms();
    let reconcile_due = env
        .services
        .reconciler
        .due(crate::deadlines::reconcile_interval().get());
    checks.push(json!({
        "name": "reconciler",
        "status": if reconcile_due && reconcile_lag.is_some() { "warn" } else { "pass" },
        "lag_ms": reconcile_lag,
        "last_repairs": env.services.reconciler.last_repairs()
    }));
    let controllers = crate::sandbox::cgroup::available_controllers();
    checks.push(json!({
        "name": "cgroup_slice",
        "status": if controllers.is_empty() { "warn" } else { "pass" },
        "controllers": controllers,
    }));
    let depths = crate::metrics::queue_depths();
    let oldest_ms = crate::metrics::queue_oldest_ms();
    let capacities = crate::daemon::workers::queue_capacities();
    let queues = capacities
        .iter()
        .zip(depths.iter())
        .zip(oldest_ms.iter())
        .map(|(((class, capacity), (_, depth)), (_, oldest))| {
            (
                (*class).to_string(),
                json!({ "depth": depth, "capacity": capacity, "oldest_ms": oldest }),
            )
        })
        .collect::<Map<String, Value>>();
    let quiet = crate::deadlines::wedge_quiet().get();
    let pool_stuck = oldest_ms
        .iter()
        .any(|(_, oldest)| oldest.is_some_and(|age| age >= quiet.as_millis() as u64));
    checks.push(json!({
        "name": "worker_pool",
        "status": if pool_stuck { "warn" } else { "pass" },
        "classes": queues.clone(),
    }));
    let last_progress = crate::metrics::last_progress_ms();
    let queued: u64 = depths.iter().map(|(_, depth)| depth).sum();
    let quiet_ms = last_progress.map(|at| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|now| now.as_millis() as u64)
            .unwrap_or(at)
            .saturating_sub(at)
    });
    let wedged = queued > 0 && quiet_ms.is_some_and(|idle| idle >= quiet.as_millis() as u64);
    if wedged {
        tracing::error!(
            queued = queued,
            quiet_ms = quiet_ms.unwrap_or(0),
            "daemon wedged: queued requests with no completions"
        );
        if std::env::var("ENCLAVE_WEDGE_ACTION").as_deref() == Ok("restart") {
            // Graceful: flag the shutdown and wake the accept loop, so
            // the sweeper joins, sockets close, and the supervisor
            // restarts a clean daemon instead of inheriting a corpse.
            tracing::error!("wedge action restart: requesting graceful shutdown");
            crate::daemon::shutdown::SIGNAL_SHUTDOWN
                .store(true, std::sync::atomic::Ordering::SeqCst);
            crate::daemon::shutdown::wake_shutdown_wait();
        }
    }
    let state = if draining {
        "draining"
    } else if wedged {
        "wedged"
    } else if checks.iter().any(|check| check["status"] == "fail") {
        "degraded"
    } else {
        "ready"
    };
    Ok(json!({
        "state": state,
        "checks": checks,
        "queues": queues,
        "active_operations": active
            .iter()
            .map(crate::daemon::active_operations::ActiveOperation::describe)
            .collect::<Vec<_>>(),
        "last_progress_at": last_progress.and_then(|millis| {
            chrono::DateTime::from_timestamp_millis(millis as i64)
                .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }),
        "wedge_detector": {
            "threshold_ms": wedge_threshold.as_millis() as u64,
            "oldest_operation_age_ms": oldest.map(|age| age.as_millis() as u64),
            "stalled": stalled,
            "progress_wedge": wedged,
        },
        "state_dir": env.config.state_dir.to_string_lossy(),
        "socket_path": env.config.socket_path.to_string_lossy(),
    }))
}

pub(super) fn draining_error() -> ApiError {
    ApiError::new(
        ErrorCode::DaemonDraining,
        "daemon is draining; retry after it restarts",
    )
    .with_retry_after_ms(1000)
}

pub(super) fn draining(env: &Env<'_>) -> bool {
    env.services
        .draining
        .load(std::sync::atomic::Ordering::SeqCst)
}
