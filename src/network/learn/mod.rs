//! Learn aggregation: what a workspace actually talks to.
//!
//! Learn (and monitor) mode relays everything while recording what
//! would have denied. This module aggregates those decision records
//! per workspace into observed names with verdicts, T3 ports, and
//! first/last sightings, and generates candidate allow rules and list
//! text from the aggregate. Aggregation reads the decision log on
//! demand, so there is no second store to drift from it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::decide::Tier;

/// Cap for names carried in one aggregate; the log window itself is
/// the outer bound, and callers truncate to their `top` below this.
mod aggregate;
mod generate;
mod options;
mod workspace;

pub use aggregate::{aggregate, by_hits, render_observed, slug_id, ObservedName};
pub use generate::generate;
pub(super) use options::Excluded;
pub use options::{ExcludeList, GenerateOptions, GenerateVerdict, Granularity};
pub use workspace::{generate_workspace, render_fragment, show_workspace, GenerateRequest};

const AGGREGATE_NAME_CAP: usize = 4096;
/// Sample IPs kept per name: recognition context, not enumeration.
const SAMPLE_IPS: usize = 3;
/// Ports are meaningless past this many distinct values per name.
const PORT_CAP: usize = 16;
/// URL prefixes kept per name: derivation context, not enumeration.
const PREFIX_CAP: usize = 16;

#[cfg(test)]
#[path = "../../../tests/src/network/learn.rs"]
mod tests;
