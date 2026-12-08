use super::*;

/// Outcome of looking up a querier's enforcing policy.
pub enum PolicyLookup {
    Found(Arc<WorkspacePolicy>),
    Absent,
    Poisoned,
}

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
    /// `Poisoned` means the table lock is poisoned: callers must fail
    /// closed (SERVFAIL) rather than treating it as "no policy", which
    /// would silently downgrade enforcement to unfiltered forwarding.
    pub fn policy_for(&self, querier: &IpAddr) -> PolicyLookup {
        match self.policies.lock() {
            Ok(table) => match table.get(querier).cloned() {
                Some(policy) => PolicyLookup::Found(policy),
                None => PolicyLookup::Absent,
            },
            Err(_) => PolicyLookup::Poisoned,
        }
    }
}
