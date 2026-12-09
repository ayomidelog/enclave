use super::*;

/// The project label for sweep events. A failed lookup must never skip
/// lifecycle work: warn once and attribute to the default project.
pub(crate) fn sweep_project(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> String {
    match crate::project::sandbox_project_for_id(state_dir, sandbox_id) {
        Ok(name) => name.unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string()),
        Err(error) => {
            tracing::warn!(
                workspace = %workspace_id,
                "project lookup failed during sweep, attributing to the default project: {error:#}"
            );
            crate::project::DEFAULT_PROJECT.to_string()
        }
    }
}

pub(crate) fn expire_leases(config: &DaemonConfig, services: &DaemonServices) {
    for lease in services.lease_manager.expire() {
        tracing::info!(
            lease = %lease.lease_id,
            holder = %lease.holder,
            "lease expired"
        );
        let release = crate::daemon::lease_release::release(config, services, &lease);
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
        let release = crate::daemon::lease_release::release(config, services, &lease);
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
}

pub(crate) fn refresh_jobs(config: &DaemonConfig, services: &DaemonServices) -> Result<()> {
    let mut draws = Vec::new();
    let running = activity_service::running_workspaces(&config.state_dir, None)?;
    // One jobs listing for the whole sweep instead of one per workspace.
    let targets: Vec<(String, String)> = running
        .iter()
        .map(|workspace| (workspace.sandbox_id.clone(), workspace.id.clone()))
        .collect();
    if let Err(error) = activity_service::reconcile_jobs_for_workspaces(
        &config.state_dir,
        &services.activity,
        &targets,
    ) {
        tracing::warn!("failed to refresh durable jobs before sweep: {error:#}");
    }
    for workspace in &running {
        let project = sweep_project(&config.state_dir, &workspace.sandbox_id, &workspace.id);
        services
            .resource_limits
            .observe(&services.events, &project, workspace);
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
    if let Err(error) = crate::project::history::record(&config.state_dir, &draws, Utc::now()) {
        tracing::warn!("failed to record usage history: {error:#}");
    }
    Ok(())
}

pub(crate) fn purge_jobs(config: &DaemonConfig, now: chrono::DateTime<chrono::Utc>) -> Result<()> {
    let removed = crate::workspace::jobs::purge_terminal_beyond_retention(
        &config.state_dir,
        crate::workspace::jobs::JobRetention::from_env(),
        now,
    )?;
    if removed > 0 {
        tracing::info!(
            "purged {removed} finished job record(s) beyond retention; running jobs are never purged"
        );
    }
    Ok(())
}

pub(crate) fn reap_jobs(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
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
    Ok(())
}

pub(crate) fn stop_idle(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    let policy = &services.policy;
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
        let project = sweep_project(&config.state_dir, &current.sandbox_id, &current.id);
        // Leases store canonical ids; also honor the legacy by-name form so a
        // lease persisted before canonicalization still protects its target.
        if services
            .lease_manager
            .blocking_workspace_name_in(&project, &current.name)
            .is_some()
            || services
                .lease_manager
                .blocking_lease_in(&project, Some(&current.sandbox_id), Some(&current.id))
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
    Ok(())
}

pub(crate) fn destroy_expired(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    let policy = &services.policy;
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
        let project = sweep_project(&config.state_dir, &current.sandbox_id, &current.id);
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
    Ok(())
}
