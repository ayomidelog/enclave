use super::*;

/// A workspace's identity for the live lease map.
pub fn workspace_key(sandbox_id: &str, workspace_id: &str) -> String {
    format!("{sandbox_id}/{workspace_id}")
}

/// Persist a job update and keep the daemon copy in step.
pub fn persist_job(state_dir: &std::path::Path, job: &JobRecord) -> Result<()> {
    jobs::persist(state_dir, job)
}

/// The process-group map for one workspace, read from durable jobs.
///
/// `ps` is a daemon request but the process table is assembled from the state
/// directory, so it uses the same records as the live service without requiring
/// a second copy of them in a read-only worker.
pub fn job_processes_from_disk(
    state_dir: &Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<BTreeMap<u32, String>> {
    Ok(
        jobs::list_for_workspace(state_dir, sandbox_id, workspace_id)?
            .into_iter()
            .filter(|job| job.mode == JobMode::Background && job.status == JobStatus::Running)
            .filter_map(|job| {
                job.process_group
                    .and_then(|pgid| u32::try_from(pgid).ok())
                    .map(|pgid| (pgid, job.id.clone()))
            })
            .collect(),
    )
}

pub fn exec_operations_from_disk(
    state_dir: &Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<BTreeMap<u32, String>> {
    Ok(
        jobs::list_for_workspace(state_dir, sandbox_id, workspace_id)?
            .into_iter()
            .filter(|job| job.status == JobStatus::Running)
            .filter_map(|job| {
                job.process_group
                    .and_then(|pgid| u32::try_from(pgid).ok())
                    .and_then(|pgid| job.exec_operation_id.clone().map(|id| (pgid, id)))
            })
            .collect(),
    )
}
