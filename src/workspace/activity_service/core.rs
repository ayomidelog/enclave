use super::*;

/// A lease for one active request.
pub struct CommandLease {
    pub(crate) service: Arc<ActivityService>,
    pub(crate) key: String,
}

impl Drop for CommandLease {
    fn drop(&mut self) {
        self.service.release(&self.key);
    }
}

/// The daemon-owned view of what is active and what is idle.
pub struct ActivityService {
    pub(crate) leases: Mutex<BTreeMap<String, usize>>,
    pub(crate) external: Mutex<BTreeMap<String, ExternalLease>>,
    pub(crate) jobs: Mutex<BTreeMap<String, JobRecord>>,
    pub(crate) cpu_baselines: Mutex<BTreeMap<(String, String), (Instant, u64)>>,
}

impl Default for ActivityService {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityService {
    pub fn new() -> Self {
        Self {
            leases: Mutex::new(BTreeMap::new()),
            external: Mutex::new(BTreeMap::new()),
            jobs: Mutex::new(BTreeMap::new()),
            cpu_baselines: Mutex::new(BTreeMap::new()),
        }
    }

    /// CPU percent from cgroup usage deltas against the last sample.
    ///
    /// The first sample for a workspace only seeds the baseline and reports
    /// nothing: a rate needs two points, and blocking the stats call to take
    /// them would put sampling cost on the request path.
    pub fn cpu_percent_for_usage(
        &self,
        sandbox_id: &str,
        workspace_id: &str,
        usage_usec: u64,
    ) -> Option<f64> {
        let now = Instant::now();
        let mut baselines = self
            .cpu_baselines
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let key = (sandbox_id.to_string(), workspace_id.to_string());
        let percent = baselines.get(&key).and_then(|(at, usage)| {
            let wall_usec = now.duration_since(*at).as_micros();
            let cpu_usec = usage_usec.saturating_sub(*usage);
            if wall_usec == 0 || usage_usec < *usage {
                return None;
            }
            Some(cpu_usec as f64 / wall_usec as f64 * 100.0)
        });
        baselines.insert(key, (now, usage_usec));
        // A baseline per workspace ever sampled would grow without bound;
        // workspaces that vanished leave entries nothing refreshes.
        while baselines.len() > 4096 {
            baselines.pop_first();
        }
        percent
    }

    /// Load jobs that are still alive after startup reconciliation.
    ///
    /// This is the startup path: dead records are reconciled on disk first, and
    /// only live ones need a place in the daemon's map. Terminal records remain
    /// available through `jobs::list` for `workspace jobs`.
    pub fn load_live_jobs(&self, state_dir: &Path) -> Result<()> {
        let live = super::reconcile::reconcile_jobs(state_dir)?;
        self.load_live_jobs_from(live);
        Ok(())
    }

    /// Install the live set startup reconciliation already computed, without
    /// listing the jobs directory again.
    pub fn load_live_jobs_from(&self, jobs: Vec<jobs::JobRecord>) {
        *self.lock_jobs() = jobs
            .into_iter()
            .filter(|job| job.status == JobStatus::Running)
            .map(|job| (job.id.clone(), job))
            .collect();
    }
}
