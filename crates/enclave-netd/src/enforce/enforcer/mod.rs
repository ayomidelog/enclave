use std::net::{IpAddr, SocketAddr};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    collapse_with_answers, decide, matches_deny, Decision, ListMatcher, Match3, Reason, RequestCtx,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::policy::{CnameMode, Mode, OnDeny};
use enclave_netpolicy::rule::{Action, Protocol};

use super::super::control::ForwarderStats;
use super::super::dns_wire;
use super::super::forwarder::{forward_tcp, forward_udp};
use super::super::record::{DecisionRecord, RecordVerdict};
use super::cache::{CacheKey, DnsCache};
use super::flight::{Flight, InFlight};
use super::types::{InsertClient, ObservedTable, PolicyTable, WorkspacePolicy, SET_GRACE_SECS};

/// Negative-cache TTL when the authority section carries no usable SOA.
mod answers;
mod chain;
mod core;
mod emit;
mod handle;
mod packet;
mod post;
mod records;
mod upstream;
mod verdict;

pub(super) use packet::{deny_response, has_additional, landed_answers, with_id};
pub(super) use records::{
    answer_addresses, effective_ttl, https_hint_addresses, rebinding_excepted,
};
pub(super) use upstream::{select_upstreams, wait_flight};
pub(super) use verdict::{enforce_deny, soft_verdict};

const NEGATIVE_DEFAULT_SECS: u64 = 60;
/// How long a follower waits for the leader's upstream answer before
/// querying itself. Covers the upstream timeout plus post-processing.
const FLIGHT_WAIT: Duration = Duration::from_secs(8);
/// Longest CNAME chain followed before the scan stops (loops).
const MAX_CNAME_HOPS: usize = 16;
/// Upstream list for policies without explicit upstreams comes from the
/// forwarder; a policy never sends upstream traffic from a workspace.
const DNS_PORT: u16 = 53;

/// Policy-enforcing DNS evaluation for workspaces with a pushed policy.
#[derive(Clone)]
pub struct Enforcer {
    pub(crate) policies: PolicyTable,
    inserts: InsertClient,
    cache: Arc<DnsCache>,
    flights: Arc<InFlight>,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    pub(crate) snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
}
