use super::*;

/// The workspaces eligible for an idle stop, in least-recently-used order.
pub fn idle_candidates(
    state_dir: &std::path::Path,
    service: &ActivityService,
    default_idle_secs: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Vec<WorkspaceMetadata>> {
    let workspaces = with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .flat_map(|sandbox| sandbox.workspaces.values().cloned())
            .collect::<Vec<_>>())
    })?;
    let mut candidates = Vec::new();
    for workspace in workspaces {
        let Some(idle_after) = activity::idle_threshold(&workspace, default_idle_secs) else {
            continue;
        };
        if service.keeps_workspace_running(&workspace.sandbox_id, &workspace.id)
            || service.has_active_foreground_job(&workspace.sandbox_id, &workspace.id)
        {
            continue;
        }
        if activity::is_idle(
            &workspace,
            idle_after,
            now,
            service.active_commands(&workspace.sandbox_id, &workspace.id),
        ) {
            candidates.push(workspace);
        }
    }
    candidates.sort_by(|a, b| {
        activity::last_activity(a)
            .cmp(&activity::last_activity(b))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(candidates)
}

/// The running workspaces in one sandbox, for capacity checks.
pub fn running_workspaces(
    state_dir: &std::path::Path,
    sandbox_id: Option<&str>,
) -> Result<Vec<WorkspaceMetadata>> {
    with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .filter(|sandbox| sandbox_id.is_none_or(|id| sandbox.metadata.id == id))
            .flat_map(|sandbox| sandbox.workspaces.values())
            .filter(|workspace| workspace.status == WorkspaceStatus::Running)
            .cloned()
            .collect())
    })
}

/// The workspaces that are stopped and old enough for destroy-after.
pub fn destroy_candidates(
    state_dir: &std::path::Path,
    default_destroy_secs: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Vec<WorkspaceMetadata>> {
    let workspaces = with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .flat_map(|sandbox| sandbox.workspaces.values().cloned())
            .collect::<Vec<_>>())
    })?;
    Ok(workspaces
        .into_iter()
        .filter(|workspace| workspace.status == WorkspaceStatus::Stopped && !workspace.keep_running)
        .filter(|workspace| {
            let Some(threshold) = activity::destroy_threshold(workspace, default_destroy_secs)
            else {
                return false;
            };
            if threshold == 0 {
                return false;
            }
            workspace
                .last_stopped_at
                .as_deref()
                .and_then(activity::parse_timestamp)
                .is_some_and(|stopped| (now - stopped).num_seconds() >= threshold as i64)
        })
        .collect())
}
