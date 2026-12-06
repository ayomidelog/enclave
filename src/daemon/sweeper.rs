//! The background activity sweep.
//!
//! The sweep is deliberately a daemon loop rather than a request path. It wakes
//! on a bounded interval, asks the activity service for work that is genuinely
//! idle, and uses the same lifecycle functions a CLI stop or destroy would use.
//! A lease held by an in-flight request is checked immediately before each
//! action, so a request that arrives during a sweep wins over an idle decision.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use enclave_protocol::EventType;

use crate::workspace::activity_service;
use crate::workspace::WorkspaceStatus;

use super::leases::LeaseScope;
use super::services::DaemonServices;
use super::DaemonConfig;

/// Spawn the sweeper. The returned handle is joined during daemon shutdown.
pub(super) fn spawn(
    config: DaemonConfig,
    services: DaemonServices,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("enclave-idle-sweeper".to_string())
        .spawn(move || {
            let interval = services.policy.sweep_interval;
            while !shutdown.load(Ordering::SeqCst) {
                if let Err(error) = sweep(&config, &services) {
                    tracing::warn!("idle sweep failed: {error:#}");
                }
                wait_or_shutdown(interval, &shutdown);
            }
        })
        .map_err(|error| anyhow::anyhow!("failed to spawn the idle sweeper: {error}"))
}

fn refresh_fqdn_policies(config: &DaemonConfig, services: &DaemonServices) {
    let workspaces = match activity_service::running_workspaces(&config.state_dir, None) {
        Ok(workspaces) => workspaces,
        Err(error) => {
            tracing::warn!("failed to list running workspaces for FQDN refresh: {error:#}");
            return;
        }
    };
    for workspace in workspaces {
        let policy = match crate::network::policy::WorkspaceNetworkPolicy::read(
            std::path::Path::new(&workspace.workspace_path),
        ) {
            Ok(policy) => policy,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "failed to read network policy for FQDN refresh: {error:#}"
                );
                continue;
            }
        };
        if !policy.has_fqdn() {
            continue;
        }
        // The DNS proxy owns the timeout sets on the nft backend, and a table
        // replace would flush them. Re-resolution only serves the static paths.
        if crate::network::nft::available() && crate::network::nft::requires_proxy(&policy) {
            continue;
        }
        let resolved = match policy.resolved() {
            Ok(resolved) => resolved,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "failed to resolve FQDN network policy; keeping the previous rules: {error:#}"
                );
                continue;
            }
        };
        let fingerprint = match serde_json::to_string(&resolved) {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                tracing::warn!(workspace = %workspace.id, "failed to fingerprint FQDN policy: {error:#}");
                continue;
            }
        };
        if !services
            .fqdn_cache
            .needs_refresh(&workspace.id, &fingerprint)
        {
            continue;
        }
        let Some(pid) = workspace.runtime_pid else {
            continue;
        };
        match policy.apply_resolved_replacing(pid, &resolved) {
            Ok(()) => services.fqdn_cache.record(&workspace.id, &fingerprint),
            Err(error) => tracing::warn!(
                workspace = %workspace.id,
                "failed to refresh FQDN network policy; keeping the previous rules: {error:#}"
            ),
        }
    }
}

fn wait_or_shutdown(interval: Duration, shutdown: &AtomicBool) {
    let deadline = std::time::Instant::now() + interval;
    while !shutdown.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        thread::sleep(remaining.min(Duration::from_millis(250)));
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
        if let Err(error) = super::reconciler::reconcile_once(config, services) {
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
    let policy = &services.policy;
    for lease in services.lease_manager.expire() {
        tracing::info!(
            lease = %lease.lease_id,
            holder = %lease.holder,
            "lease expired"
        );
        let release = super::lease_release::release(config, services, &lease);
        services.events.publish_in(
            &lease.project,
            enclave_protocol::EventType::LeaseExpired,
            lease.target.sandbox.clone(),
            lease.target.workspace.clone(),
            None,
            serde_json::json!({
                "lease_id": lease.lease_id,
                "holder": lease.holder,
                "reason": "ttl_expired",
                "release": release,
            }),
        );
    }
    for lease in services.lease_manager.expire_handoff() {
        tracing::info!(
            lease = %lease.lease_id,
            holder = %lease.holder,
            "lease handoff timed out after restart"
        );
        let release = super::lease_release::release(config, services, &lease);
        services.events.publish_in(
            &lease.project,
            enclave_protocol::EventType::LeaseExpired,
            lease.target.sandbox.clone(),
            lease.target.workspace.clone(),
            None,
            serde_json::json!({
                "lease_id": lease.lease_id,
                "holder": lease.holder,
                "reason": "handoff_timeout",
                "release": release,
            }),
        );
    }
    refresh_fqdn_policies(config, services);
    let mut draws = Vec::new();
    for workspace in activity_service::running_workspaces(&config.state_dir, None)? {
        if let Err(error) = activity_service::reconcile_workspace_jobs(
            &config.state_dir,
            &services.activity,
            &workspace.sandbox_id,
            &workspace.id,
        ) {
            tracing::warn!(
                workspace = %workspace.id,
                "failed to refresh durable jobs before sweep: {error:#}"
            );
        }
        let project =
            crate::project::sandbox_project_for_id(&config.state_dir, &workspace.sandbox_id)?
                .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string());
        services
            .resource_limits
            .observe(&services.events, &project, &workspace);
        draws.push((
            project,
            crate::project::accounting::WorkspaceDraw {
                memory_bytes: workspace.limits.memory_bytes.unwrap_or(0),
                cpu_percent: workspace.limits.cpu_percent.unwrap_or(0.0),
                disk_bytes: workspace.limits.disk_bytes.unwrap_or(0),
            },
        ));
    }
    if let Err(error) = crate::project::accounting::sample(&config.state_dir, &draws, Utc::now()) {
        tracing::warn!("failed to sample usage accounting: {error:#}");
    }
    let expired = services
        .activity
        .reap_expired_jobs(&config.state_dir, now)?;
    for (workspace_id, job_id) in expired {
        tracing::info!(
            workspace = %workspace_id,
            job = %job_id,
            "background job TTL expired; signalling its process group"
        );
    }
    let candidates = if policy.evict_idle {
        activity_service::idle_candidates(
            &config.state_dir,
            &services.activity,
            policy.idle_stop_after_secs,
            now,
        )?
    } else {
        Vec::new()
    };
    for workspace in candidates {
        // The candidate list is a snapshot. Take the same lifecycle lease a
        // normal stop takes before re-reading it, so a start, stop, resize, or
        // destroy cannot change the record while this sweep is acting on it.
        // The lease is deliberately acquired before the re-read: checking first
        // and acquiring second leaves exactly the race the lease exists to close.
        let _lease = match services.leases.acquire(LeaseScope::Workspace {
            sandbox: workspace.sandbox_id.clone(),
            workspace: workspace.id.clone(),
        }) {
            Ok(lease) => lease,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "idle sweep could not acquire the workspace lifecycle lease: {error:#}"
                );
                continue;
            }
        };
        let current = match crate::workspace::workspace_metadata(
            &config.state_dir,
            &workspace.sandbox_id,
            &workspace.id,
        ) {
            Ok(workspace) => workspace,
            Err(_) => continue,
        };
        let project =
            crate::project::sandbox_project_for_id(&config.state_dir, &current.sandbox_id)?
                .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string());
        if services
            .lease_manager
            .blocking_workspace_name_in(&project, &current.name)
            .is_some()
        {
            tracing::info!(
                workspace = %current.name,
                "idle stop skipped because the workspace is leased"
            );
            continue;
        }
        if current.status != WorkspaceStatus::Running
            || services
                .activity
                .active_commands(&current.sandbox_id, &current.id)
                > 0
            || services
                .activity
                .has_active_foreground_job(&current.sandbox_id, &current.id)
            || services
                .port_publisher
                .has_live_workspace_connections(&current.sandbox_id, &current.id)
            || services
                .activity
                .keeps_workspace_running(&current.sandbox_id, &current.id)
        {
            continue;
        }
        if let Some(threshold) =
            crate::workspace::idle_threshold(&current, policy.idle_stop_after_secs)
        {
            if !crate::workspace::is_idle(
                &current,
                threshold,
                now,
                services
                    .activity
                    .active_commands(&current.sandbox_id, &current.id),
            ) {
                continue;
            }
        }
        if current.snapshot_policy.before_idle_stop {
            let snapshot_name = format!(
                "auto-pre-idle-stop-{}",
                chrono::Utc::now().format("%Y%m%d%H%M%S")
            );
            if let Err(error) = crate::workspace::create_workspace_snapshot(
                &config.state_dir,
                &current.sandbox_id,
                &current.id,
                Some(&snapshot_name),
            ) {
                tracing::warn!(
                    workspace = %current.id,
                    "automatic pre-idle-stop snapshot failed: {error:#}"
                );
            }
        }
        tracing::info!(
            workspace = %current.id,
            sandbox = %current.sandbox_id,
            "stopping idle workspace"
        );
        match crate::workspace::stop_workspace_with_certificate(
            &config.state_dir,
            &current.sandbox_id,
            &current.id,
        ) {
            Ok((metadata, certificate)) => {
                // The stop path cancels the jobs only after the runtime cleanup
                // has succeeded. Pruning here only removes terminal entries from
                // the live map; the durable records remain for `workspace jobs`.
                services
                    .activity
                    .prune_terminal_jobs(&metadata.sandbox_id, &metadata.id);
                services
                    .port_publisher
                    .clear_workspace_ports(&metadata.sandbox_id, &metadata.id);
                services.events.publish_in(
                    &project,
                    EventType::WorkspaceIdleStop,
                    Some(metadata.sandbox_id.clone()),
                    Some(metadata.id.clone()),
                    None,
                    serde_json::json!({ "reason": "idle" }),
                );
                if !certificate.is_complete() {
                    services.events.publish_in(
                        &project,
                        EventType::CleanupIncomplete,
                        Some(metadata.sandbox_id.clone()),
                        Some(metadata.id.clone()),
                        None,
                        serde_json::json!({
                            "phase": "idle_stop",
                            "error": certificate.failure_summary(),
                        }),
                    );
                    crate::workspace::record_incomplete(
                        &config.state_dir,
                        &metadata.sandbox_id,
                        &metadata.id,
                        "idle_stop",
                        &certificate.failure_summary(),
                    );
                    tracing::warn!(
                        workspace = %metadata.id,
                        "idle stop left resources behind: {}",
                        certificate.failure_summary()
                    );
                }
            }
            Err(error) => tracing::warn!(
                workspace = %current.id,
                "idle stop failed: {error:#}"
            ),
        }
    }

    let expired_workspaces =
        activity_service::destroy_candidates(&config.state_dir, policy.destroy_after_secs, now)?;
    for workspace in expired_workspaces {
        // A destroy is a lifecycle mutation too. A workspace may have been
        // started or pinned between building the candidate list and this loop,
        // so serialize and re-evaluate the current record under the lease.
        let _lease = match services.leases.acquire(LeaseScope::Workspace {
            sandbox: workspace.sandbox_id.clone(),
            workspace: workspace.id.clone(),
        }) {
            Ok(lease) => lease,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "destroy-after sweep could not acquire the workspace lifecycle lease: {error:#}"
                );
                continue;
            }
        };
        let current = match crate::workspace::workspace_metadata(
            &config.state_dir,
            &workspace.sandbox_id,
            &workspace.id,
        ) {
            Ok(current) => current,
            Err(_) => continue,
        };
        let project =
            crate::project::sandbox_project_for_id(&config.state_dir, &current.sandbox_id)?
                .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string());
        let _project = crate::project::ProjectScope::enter(Some(&project));
        if current.status != WorkspaceStatus::Stopped
            || current.keep_running
            || services
                .activity
                .active_commands(&current.sandbox_id, &current.id)
                > 0
        {
            continue;
        }
        let Some(threshold) =
            crate::workspace::destroy_threshold(&current, policy.destroy_after_secs)
        else {
            continue;
        };
        let expired = current
            .last_stopped_at
            .as_deref()
            .and_then(crate::workspace::parse_timestamp)
            .is_some_and(|stopped| (now - stopped).num_seconds() >= threshold as i64);
        if threshold == 0 || !expired {
            continue;
        }
        tracing::info!(
            workspace = %current.id,
            sandbox = %current.sandbox_id,
            "destroying workspace after its retention window"
        );
        match crate::workspace::destroy_workspace_with_mode(
            &config.state_dir,
            &current.sandbox_id,
            &current.id,
            crate::workspace::CleanupMode::Normal,
        ) {
            Ok(report) => {
                services.events.publish_in(
                    &project,
                    EventType::WorkspaceRetentionDestroy,
                    Some(current.sandbox_id.clone()),
                    Some(current.id.clone()),
                    None,
                    serde_json::json!({ "reason": "retention" }),
                );
                if !report.certificate.is_complete() {
                    services.events.publish_in(
                        &project,
                        EventType::CleanupIncomplete,
                        Some(current.sandbox_id.clone()),
                        Some(current.id.clone()),
                        None,
                        serde_json::json!({
                            "phase": "retention_destroy",
                            "error": report.certificate.failure_summary(),
                        }),
                    );
                    crate::workspace::record_incomplete(
                        &config.state_dir,
                        &current.sandbox_id,
                        &current.id,
                        "retention_destroy",
                        &report.certificate.failure_summary(),
                    );
                }
            }
            Err(error) => tracing::warn!(
                workspace = %current.id,
                "destroy-after failed: {error:#}"
            ),
        }
    }
    retain_snapshots(config, services, now);
    Ok(())
}

/// Take due scheduled snapshots and enforce per-workspace retention. Expired
/// snapshots always go; count retention applies where configured, and a disk
/// under pressure keeps one snapshot per workspace. Pins are never touched.
fn retain_snapshots(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) {
    let workspaces = match crate::workspace::list_workspaces(&config.state_dir, None) {
        Ok(workspaces) => workspaces,
        Err(error) => {
            tracing::warn!("snapshot retention could not list workspaces: {error:#}");
            return;
        }
    };
    let pressured = disk_pressured(&config.state_dir, config.snapshot_high_water_percent);
    if pressured {
        tracing::warn!(
            "state disk is over the snapshot high-water mark; retaining one snapshot per workspace"
        );
    }
    for workspace in workspaces {
        let _lease = match services.leases.acquire(LeaseScope::Workspace {
            sandbox: workspace.sandbox_id.clone(),
            workspace: workspace.id.clone(),
        }) {
            Ok(lease) => lease,
            Err(_) => continue,
        };
        let current = match crate::workspace::workspace_metadata(
            &config.state_dir,
            &workspace.sandbox_id,
            &workspace.id,
        ) {
            Ok(current) => current,
            Err(_) => continue,
        };
        if let Some(interval) = current.snapshot_policy.auto_interval_secs {
            if auto_snapshot_due(current.last_auto_snapshot_at.as_deref(), interval, now) {
                let name = format!("auto-scheduled-{}", now.format("%Y%m%d%H%M%S"));
                match crate::workspace::create_workspace_snapshot_with_options(
                    &config.state_dir,
                    &current.sandbox_id,
                    &current.id,
                    Some(&name),
                    crate::workspace::SnapshotOptions {
                        labels: BTreeMap::from([("auto".to_string(), "scheduled".to_string())]),
                        ..crate::workspace::SnapshotOptions::default()
                    },
                ) {
                    Ok(_) => {
                        if let Err(error) = crate::workspace::record_auto_snapshot_at(
                            &config.state_dir,
                            &current.sandbox_id,
                            &current.id,
                            &now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        ) {
                            tracing::warn!(
                                workspace = %current.id,
                                "failed to record scheduled snapshot time: {error:#}"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        workspace = %current.id,
                        "scheduled snapshot failed: {error:#}"
                    ),
                }
            }
        }
        let keep = if pressured {
            1
        } else {
            match current.snapshot_policy.retain_latest {
                Some(keep) => keep,
                None => continue,
            }
        };
        match crate::workspace::gc_workspace_snapshots(
            &config.state_dir,
            &current.sandbox_id,
            &current.id,
            keep,
            None,
        ) {
            Ok(removed) => {
                if !removed.is_empty() {
                    tracing::info!(
                        workspace = %current.id,
                        removed = removed.len(),
                        "snapshot retention collected old snapshots"
                    );
                }
            }
            Err(error) => tracing::warn!(
                workspace = %current.id,
                "snapshot retention failed: {error:#}"
            ),
        }
    }
}

fn auto_snapshot_due(
    last: Option<&str>,
    interval_secs: u64,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if interval_secs == 0 {
        return false;
    }
    let Some(last) = last.and_then(|at| {
        chrono::DateTime::parse_from_rfc3339(at)
            .ok()
            .map(|time| time.with_timezone(&chrono::Utc))
    }) else {
        return true;
    };
    (now - last).num_seconds() >= interval_secs as i64
}

fn disk_pressured(state_dir: &std::path::Path, high_water_percent: u8) -> bool {
    if high_water_percent == 0 || high_water_percent > 100 {
        return false;
    }
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let path = match std::ffi::CString::new(state_dir.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return false,
    };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return false;
    }
    if stat.f_blocks == 0 {
        return false;
    }
    let used_percent = (stat.f_blocks - stat.f_bavail) as f64 / stat.f_blocks as f64 * 100.0;
    used_percent >= high_water_percent as f64
}

#[cfg(test)]
#[path = "../../tests/src/daemon/sweeper.rs"]
mod tests;
