//! Workspace network policy: legacy set/reapply, document CRUD, rules,
//! profiles, explain, live apply, log/summary reads, and the monitor flag.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::decide::{decide, RequestCtx, Tier, Verdict};
use enclave_netpolicy::name::normalize_name;
use enclave_netpolicy::policy::{AdminFlags, DefaultAction, Mode};
use sha2::Digest;

use crate::network::policy::WorkspaceNetworkPolicy;
use crate::network::policy_doc::{self, AppliedBackend, AppliedPolicy, PresetRef};

mod apply;
mod backend;
mod doc;
mod explain;
mod legacy;
mod monitor;
mod profiles;
mod reads;
mod revoke;
mod rules;

pub(super) use apply::sandbox_for_workspace;
pub(crate) use apply::{
    apply_netpolicy_doc, apply_netpolicy_to_target, reapply_all_documented,
    reapply_all_documented_count, reapply_profile_consumers, reapply_project_documented,
};
pub(super) use backend::apply_inner;
#[cfg(test)]
pub(super) use backend::apply_with_backend;
pub(super) use doc::mutate_netpolicy_doc;
pub use doc::{clear_netpolicy_doc, set_netpolicy_doc, validate_netpolicy_candidate};
pub(super) use explain::load_pinned_snapshots;
pub use explain::{explain_netpolicy_request, ExplainRequest};
pub(super) use legacy::provision_running_resolv_conf;
pub use legacy::set_workspace_network_policy;
pub(crate) use legacy::{reapply_workspace_network_policy, set_workspace_network_policy_committed};
#[cfg(test)]
pub(crate) use monitor::monitor_marker_path;
pub(crate) use monitor::{network_monitor_enabled, set_network_monitor};
pub(crate) use profiles::template_network_drift;
pub use profiles::{save_netpolicy_profile, use_netpolicy_profile};
pub use reads::{network_log, network_summary, LogFilter};
pub(super) use revoke::{revoke_condemned, snapshot_attribution, workspace_netns_alive};
pub(crate) use rules::ApplyTarget;
pub use rules::{add_netpolicy_rule, remove_netpolicy_rule, set_netpolicy_mode};

#[cfg(test)]
#[path = "../../../tests/src/workspace/network_policy/mod.rs"]
mod tests;
