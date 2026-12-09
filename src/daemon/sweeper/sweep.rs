use super::*;

pub(crate) fn wait_or_shutdown(interval: Duration, shutdown: &AtomicBool) {
    let deadline = std::time::Instant::now() + interval;
    while !shutdown.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

/// Run one sweep. This is public within the daemon so tests can drive it
/// without waiting for the background interval.
pub(crate) fn sweep(config: &DaemonConfig, services: &DaemonServices) -> Result<()> {
    sweep_at(config, services, chrono::Utc::now())?;
    if services
        .reconciler
        .due(crate::deadlines::reconcile_interval().get())
    {
        if let Err(error) = crate::daemon::reconciler::reconcile_once(config, services) {
            tracing::warn!("periodic reconciliation failed: {error:#}");
        }
    }
    Ok(())
}

/// Run one sweep against an explicit clock.
///
/// Tests use this to make a workspace idle without sleeping for its configured
/// threshold. Production always reaches it through [`sweep`].
pub(crate) fn sweep_at(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    refresh_fqdn_policies(config, services);
    // The phases are independent: one failing must not skip the rest.
    // Failures accumulate and report together.
    let mut failed = Vec::new();
    for (name, result) in [
        ("refresh jobs", refresh_jobs(config, services)),
        ("reap jobs", reap_jobs(config, services, now)),
        ("purge jobs", purge_jobs(config, now)),
        ("stop idle", stop_idle(config, services, now)),
        ("destroy expired", destroy_expired(config, services, now)),
    ] {
        if let Err(error) = result {
            failed.push(format!("{name}: {error:#}"));
        }
    }
    retain_snapshots(config, services, now);
    // Lease expiry runs its on_release actions inline, and each can block on
    // lifecycle leases and full stop/destroy operations. Running it first
    // let one slow release stall every time-sensitive phase above; it goes
    // last, after idle-stop and destroy-expired have had their pass. (The
    // phases re-check blocking leases live, so an about-to-expire lease
    // still protects its workspace during this sweep.)
    expire_leases(config, services);
    if failed.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "idle sweep phases failed: {}",
            failed.join("; ")
        ))
    }
}
