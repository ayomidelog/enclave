use super::*;

impl ActivityService {
    /// Whether a foreground job from a detached helper or a previous daemon is
    /// still alive. The in-memory lease covers only this daemon's own request.
    pub fn has_active_foreground_job(&self, sandbox_id: &str, workspace_id: &str) -> bool {
        self.jobs_for_workspace(sandbox_id, workspace_id)
            .into_iter()
            .any(|job| {
                job.mode == JobMode::Foreground
                    && job.status == JobStatus::Running
                    && job_alive(&job)
            })
    }

    /// Remove terminal job records from the live map.
    ///
    /// The durable files stay for `workspace jobs`; this only prevents a stopped
    /// workspace's old running entries from pinning its next runtime.
    pub fn prune_terminal_jobs(&self, sandbox_id: &str, workspace_id: &str) {
        self.lock_jobs().retain(|_, job| {
            job.sandbox_id != sandbox_id
                || job.workspace_id != workspace_id
                || job.status == JobStatus::Running
        });
    }

    /// Promote durable jobs that are still alive into the live map.
    ///
    /// The daemon may have restarted since a job started. Startup reconciliation
    /// leaves live records on disk; this recovers them before a sweep decides the
    /// workspace is idle.
    pub fn refresh_jobs_for_workspace(
        &self,
        state_dir: &Path,
        sandbox_id: &str,
        workspace_id: &str,
    ) -> Result<()> {
        for job in jobs::list_for_workspace(state_dir, sandbox_id, workspace_id)? {
            if job.status == JobStatus::Running && job_alive(&job) {
                self.update_job(job);
            }
        }
        Ok(())
    }

    /// Remember a running job until it finishes. The durable copy is written
    /// by the caller after its process identity is known.
    ///
    /// The live map holds running jobs only. Finished records stay on disk for
    /// `workspace jobs`; keeping them here too would grow the map by one entry
    /// per exec for the lifetime of the daemon and slow every scan over it.
    pub fn register_job(&self, job: JobRecord) {
        self.lock_jobs().insert(job.id.clone(), job);
    }

    /// Refresh a running job. Callers must pass [`Self::evict_job`] a job that
    /// just finished instead of updating it to a terminal status.
    pub fn update_job(&self, job: JobRecord) {
        self.lock_jobs().insert(job.id.clone(), job);
    }

    /// Forget a finished job. Its durable record keeps the terminal outcome.
    pub fn evict_job(&self, job_id: &str) {
        self.lock_jobs().remove(job_id);
    }

    pub fn finish_job(
        &self,
        state_dir: &Path,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
        error: Option<String>,
    ) -> Result<bool> {
        let changed = jobs::finish_if_running(state_dir, job_id, status, exit_code, error)?;
        if !changed {
            return Ok(false);
        }
        self.evict_job(job_id);
        Ok(true)
    }

    pub fn job(&self, job_id: &str) -> Option<JobRecord> {
        self.lock_jobs().get(job_id).cloned()
    }

    /// The live jobs for one workspace.
    pub fn jobs_for_workspace(&self, sandbox_id: &str, workspace_id: &str) -> Vec<JobRecord> {
        self.lock_jobs()
            .values()
            .filter(|job| job.sandbox_id == sandbox_id && job.workspace_id == workspace_id)
            .cloned()
            .collect()
    }

    /// Whether a background job explicitly asks to keep its workspace running.
    pub fn keeps_workspace_running(&self, sandbox_id: &str, workspace_id: &str) -> bool {
        self.jobs_for_workspace(sandbox_id, workspace_id)
            .into_iter()
            .any(|job| {
                job.mode == JobMode::Background
                    && job.keep_running
                    && job.status == JobStatus::Running
            })
    }

    /// The process groups a workspace currently owns through job records.
    pub fn job_processes(&self, sandbox_id: &str, workspace_id: &str) -> BTreeMap<u32, String> {
        self.jobs_for_workspace(sandbox_id, workspace_id)
            .into_iter()
            .filter(|job| job.mode == JobMode::Background && job.status == JobStatus::Running)
            .filter_map(|job| {
                // A detached helper is made the leader of its own process
                // group before exec, so the helper pid is also the group id
                // inherited by every process the command starts.
                job.process_group
                    .and_then(|pgid| u32::try_from(pgid).ok())
                    .map(|pgid| (pgid, job.id.clone()))
            })
            .collect()
    }

    /// Stop background jobs whose explicit TTL has expired.
    pub fn reap_expired_jobs(
        &self,
        state_dir: &Path,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, String)>> {
        // Recover live records left by a previous daemon before deciding which
        // TTLs have expired. The durable list is authoritative here, so a job
        // cannot escape its TTL merely because the live map was rebuilt.
        let expired = jobs::list(state_dir)?
            .into_iter()
            .filter(|job| job.status == JobStatus::Running && job.mode == JobMode::Background)
            .filter(|job| job.expired(now))
            .collect::<Vec<_>>();
        let mut cancelled = Vec::new();
        for mut job in expired {
            if !job_alive(&job) {
                job.status = JobStatus::Failed;
                job.finished_at = Some(activity::now());
                job.error = Some("background job exited before its TTL expired".to_string());
                jobs::persist(state_dir, &job)?;
                self.evict_job(&job.id);
                continue;
            }
            let exited = terminate_job(&job);
            job.status = if exited {
                JobStatus::Cancelled
            } else {
                JobStatus::Failed
            };
            job.finished_at = Some(activity::now());
            job.error = Some(if exited {
                "background job TTL expired".to_string()
            } else {
                "background job TTL expired but its process group survived SIGKILL".to_string()
            });
            jobs::persist(state_dir, &job)?;
            self.evict_job(&job.id);
            if exited {
                cancelled.push((job.workspace_id.clone(), job.id.clone()));
            }
        }
        Ok(cancelled)
    }

    pub(crate) fn lock_leases(&self) -> MutexGuard<'_, BTreeMap<String, usize>> {
        self.leases
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn lock_jobs(&self) -> MutexGuard<'_, BTreeMap<String, JobRecord>> {
        self.jobs.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn lock_external(&self) -> MutexGuard<'_, BTreeMap<String, ExternalLease>> {
        self.external
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}
