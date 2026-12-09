//! Top-level `network` commands: policy show/set/allow/deny/rule/mode/drift/preset,
//! offline validate and explain, and monitor/log/summary.

use super::*;
use enclave::cli::{
    NetworkCaCommand, NetworkCommands, NetworkLayersCommand, NetworkLearnCommand,
    NetworkListsCommand, NetworkPresetCommand, NetworkProfilesCommand, NetworkRuleCommand,
    NetworkSystemLayerCommand,
};

mod ca;
mod compound;
mod explain;
mod layers;
mod learn;
mod lists;
mod observe;
mod policy;
mod presets;
mod profiles;

pub(super) use policy::network_command;
