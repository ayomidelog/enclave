//! Legacy workspace network policy: types, ceilings, validation,
//! resolution, iptables/nft apply, script rendering, and storage.

use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::hostcmd::HostCommand;

use super::ipam;

mod apply;
mod ceiling;
mod construct;
mod model;
mod render;
mod resolve;
mod store;
mod types;
mod validate;

#[cfg(test)]
pub(super) use apply::splice_ruleset;
pub use ceiling::NetworkCeiling;
pub use model::WorkspaceNetworkPolicy;
#[cfg(test)]
pub(super) use store::add_iptables_counters;
pub use types::{
    DnsMode, EgressAction, EgressRule, IngressRule, NetworkDnsPolicy, NetworkLimits, PolicyDefault,
};
pub(super) use validate::policy_error;

#[cfg(test)]
#[path = "../../../tests/src/network/policy.rs"]
mod tests;
