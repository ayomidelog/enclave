//! Stateless network endpoints: lists, feeds, presets, profiles, learn,
//! layers, CA, explain/validate, and log/summary/report reads.
//!
//! Each submodule owns one area; the handlers call in through the
//! re-exports below, so the call sites read as before.

use std::collections::BTreeMap;
use std::net::IpAddr;

use enclave_netpolicy::compiler::{compile, CompileError, RawPolicyBundle};
use enclave_netpolicy::decide::{decide, request_ctx, EmptyLists};
use enclave_netpolicy::policy::AdminFlags;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::network::decision_log;

mod ca;
mod explain;
mod layers;
mod learn;
mod lists;
mod observability;
mod presets;
mod profiles;

pub(super) use ca::{ca_show, ca_status};
pub(super) use explain::{explain, validate};
pub(super) use layers::{
    project_layer_clear, project_layer_set, project_layer_show, system_layer_clear,
    system_layer_set, system_layer_show,
};
pub(super) use learn::{learn_generate, learn_show};
pub(super) use lists::{
    feed_catalog, list_catalog, list_channel, list_create, list_delete, list_delete_version,
    list_diff, list_entries, list_refresh, list_show, list_version,
};
pub(super) use observability::{log, report, report_csv, stats, summary};
pub(super) use presets::{preset_catalog, preset_show};
pub(super) use profiles::{profile_catalog, profile_delete, profile_show, profile_write};

#[cfg(test)]
#[path = "../../../../tests/src/daemon/api/network/mod.rs"]
mod tests;
