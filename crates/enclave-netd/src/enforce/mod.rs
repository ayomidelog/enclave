//! Policy-enforcing DNS evaluation.
//!
//! Workspaces with a pushed policy resolve through [`Enforcer::handle`]:
//! the queried name is decided at T2, denied names answer per `on_deny`,
//! and allowed names forward upstream with answer post-processing
//! (rebinding filter, CNAME deny-scan, TTL clamp, ECH strip). Admitted
//! addresses reach the T1 sets through [`InsertClient`]; `netd` relays an
//! answer only after the daemon admits its addresses, and fails closed
//! (SERVFAIL) on refusal or timeout. Workspaces without a policy never
//! reach this module: the forwarder serves them unfiltered as before.

mod cache;
mod enforcer;
mod flight;
mod types;

pub use cache::DnsCache;
pub use enforcer::{Enforcer, PolicyLookup};
pub use flight::InFlight;
pub use types::{
    complete_insert, pin_netns, InsertClient, ObservedTable, PendingInserts, PolicyTable,
    WorkspacePolicy, CACHE_CAP, SET_GRACE_SECS,
};

#[cfg(test)]
mod tests;
