use super::*;

/// Mark persisted jobs as failed after their supervisor disappeared, and
/// return the still-running live ones so startup loading does not list the
/// jobs directory a second time.
pub fn reconcile_jobs(state_dir: &Path) -> Result<Vec<jobs::JobRecord>> {
    let mut live = Vec::new();
    for mut job in jobs::list(state_dir)? {
        if job.status != JobStatus::Running {
            continue;
        }
        if job_alive(&job) {
            live.push(job);
            continue;
        }
        job.status = JobStatus::Failed;
        job.finished_at = Some(activity::now());
        job.error = Some("the daemon restarted while this job was running".to_string());
        jobs::persist(state_dir, &job)?;
    }
    Ok(live)
}

/// Reconcile jobs for many workspaces from ONE directory listing instead of
/// one listing per workspace per sweep.
pub fn reconcile_jobs_for_workspaces(
    state_dir: &Path,
    service: &ActivityService,
    targets: &[(String, String)],
) -> Result<usize> {
    let wanted: std::collections::HashSet<(&str, &str)> = targets
        .iter()
        .map(|(sandbox, workspace)| (sandbox.as_str(), workspace.as_str()))
        .collect();
    let mut changed = 0usize;
    for mut job in jobs::list(state_dir)? {
        if job.status != JobStatus::Running
            || !wanted.contains(&(job.sandbox_id.as_str(), job.workspace_id.as_str()))
        {
            continue;
        }
        if job_alive(&job) {
            service.update_job(job);
            continue;
        }
        job.status = JobStatus::Failed;
        job.finished_at = Some(activity::now());
        job.error = Some("job process exited before its supervisor observed it".to_string());
        jobs::persist(state_dir, &job)?;
        service.evict_job(&job.id);
        changed += 1;
    }
    Ok(changed)
}

/// Reconcile jobs owned by one workspace against their live process identities.
pub fn reconcile_workspace_jobs(
    state_dir: &Path,
    service: &ActivityService,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<usize> {
    reconcile_jobs_for_workspaces(
        state_dir,
        service,
        &[(sandbox_id.to_string(), workspace_id.to_string())],
    )
}

/// Whether a job still has the process identity it recorded.
pub fn job_alive(job: &JobRecord) -> bool {
    let Some(pid) = job.pid else {
        return false;
    };
    let Some(starttime_ticks) = job.starttime_ticks else {
        // A job without a start time is not an identity. Treat it as dead so a
        // recycled pid cannot make stale work look alive or signallable.
        return false;
    };
    if processes::process_matches(pid, Some(starttime_ticks)) {
        return true;
    }
    job.process_group.is_some_and(|pgid| {
        processes::process_group_alive(pgid, Some(starttime_ticks))
            || processes::process_group_has_members(pgid, Some(starttime_ticks))
    })
}

/// Terminate a TTL-expired job, escalating to SIGKILL after the configured
/// graceful window. A process that ignores SIGTERM must not keep its job record
/// and its workspace resources alive forever.
pub(crate) fn terminate_job(job: &JobRecord) -> bool {
    if !job_alive(job) {
        return true;
    }
    signal_job(job, libc::SIGTERM);
    if wait_for_job_exit(job, crate::deadlines::runtime_term_grace().get()) {
        return true;
    }
    signal_job(job, libc::SIGKILL);
    wait_for_job_exit(job, crate::deadlines::runtime_kill_grace().get())
}

fn signal_job(job: &JobRecord, signal: i32) {
    let Some(pid) = job.pid else {
        return;
    };
    if let Some(pgid) = job.process_group {
        if session::signal_process_group(pid, job.starttime_ticks, pgid, signal).is_ok() {
            return;
        }
    }
    if job
        .starttime_ticks
        .is_some_and(|starttime| processes::process_matches(pid, Some(starttime)))
    {
        let _ = unsafe { libc::kill(pid as i32, signal) };
    }
}

fn wait_for_job_exit(job: &JobRecord, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if !job_alive(job) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    !job_alive(job)
}

/// Mark stopped workspaces' timestamps in a registry snapshot.
pub fn mark_stopped_workspaces(state_dir: &Path, workspace_ids: &BTreeSet<String>) -> Result<()> {
    if workspace_ids.is_empty() {
        return Ok(());
    }
    with_registry_mut(state_dir, |registry| {
        for sandbox in registry.sandboxes.values_mut() {
            for workspace in sandbox.workspaces.values_mut() {
                if workspace_ids.contains(&workspace.id) {
                    activity::mark_stopped(workspace);
                    crate::workspace::control::persist_workspace_metadata(workspace)?;
                }
            }
        }
        Ok(())
    })
}
