use super::*;

impl Enforcer {
    pub fn new(
        policies: PolicyTable,
        inserts: InsertClient,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        observed: Arc<ObservedTable>,
        snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    ) -> Self {
        Self {
            policies,
            inserts,
            cache: Arc::new(DnsCache::new()),
            flights: Arc::new(InFlight::new()),
            records,
            stats,
            observed,
            snapshots,
        }
    }

    pub(crate) fn lists(&self) -> &enclave_netpolicy::lists::SnapshotStore {
        &self.snapshots
    }

    /// The answer cache, so policy installs can evict the workspace
    /// they re-render for.
    pub(crate) fn cache_handle(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    /// The enforcing policy for a querier, if the daemon pushed one.
    /// `Err(())` means the table lock is poisoned: callers must fail
    /// closed (SERVFAIL) rather than treating it as "no policy", which
    /// would silently downgrade enforcement to unfiltered forwarding.
    pub fn policy_for(&self, querier: &IpAddr) -> Result<Option<Arc<WorkspacePolicy>>, ()> {
        match self.policies.lock() {
            Ok(table) => Ok(table.get(querier).cloned()),
            Err(_) => Err(()),
        }
    }
}
