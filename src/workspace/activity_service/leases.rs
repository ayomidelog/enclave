use super::*;

impl ActivityService {
    /// Take a lease for a request and touch its activity in one step.
    ///
    /// The request handlers use this so a direct command's timestamp and its
    /// lease are established before the command can race an idle sweep.
    pub fn begin_request(
        self: &Arc<Self>,
        state_dir: &Path,
        sandbox_id: &str,
        workspace_id: &str,
    ) -> Result<CommandLease> {
        let lease = self.acquire(sandbox_id, workspace_id);
        activity::touch_registry_only(
            state_dir,
            sandbox_id,
            workspace_id,
            activity::ActivityKind::Request,
        )?;
        Ok(lease)
    }

    /// Take a lease for a request that is about to act on a workspace.
    pub fn acquire(self: &Arc<Self>, sandbox_id: &str, workspace_id: &str) -> CommandLease {
        let key = workspace_key(sandbox_id, workspace_id);
        let mut leases = self.lock_leases();
        *leases.entry(key.clone()).or_insert(0) += 1;
        drop(leases);
        CommandLease {
            service: Arc::clone(self),
            key,
        }
    }

    pub(crate) fn release(&self, key: &str) {
        let mut leases = self.lock_leases();
        if let Some(count) = leases.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                leases.remove(key);
            }
        }
    }

    /// Take a lease on behalf of a CLI process that will run the command
    /// directly. The lease remains until the CLI releases it or its owner exits.
    pub fn begin_external(
        &self,
        sandbox_id: &str,
        workspace_id: &str,
        owner_pid: u32,
        owner_starttime_ticks: u64,
    ) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        self.lock_external().insert(
            token.clone(),
            ExternalLease {
                sandbox_id: sandbox_id.to_string(),
                workspace_id: workspace_id.to_string(),
                owner_pid,
                owner_starttime_ticks,
            },
        );
        token
    }

    pub fn end_external(&self, token: &str) -> bool {
        self.lock_external().remove(token).is_some()
    }

    /// How many live command leases a workspace holds.
    pub fn active_commands(&self, sandbox_id: &str, workspace_id: &str) -> usize {
        let live = self
            .lock_leases()
            .get(&workspace_key(sandbox_id, workspace_id))
            .copied()
            .unwrap_or(0);
        let mut external = self.lock_external();
        // A CLI that exits without releasing its token is not a lease anymore.
        // Reaping the entry here keeps a long-lived daemon from accumulating
        // dead owners and makes the count the truth at the moment it is asked.
        external.retain(|_, lease| {
            session::process_matches(lease.owner_pid, Some(lease.owner_starttime_ticks))
        });
        let external = external
            .values()
            .filter(|lease| lease.sandbox_id == sandbox_id && lease.workspace_id == workspace_id)
            .count();
        live.saturating_add(external)
    }
}

pub(crate) struct ExternalLease {
    sandbox_id: String,
    workspace_id: String,
    owner_pid: u32,
    owner_starttime_ticks: u64,
}
