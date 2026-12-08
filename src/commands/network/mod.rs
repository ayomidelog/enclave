//! The `network` command tree: policy show/set, rules, profiles, lists,
//! feeds, presets, learn, CA, layers, log, and reports against the daemon,
//! plus offline `validate`/`explain` against a file.

use std::path::Path;

use anyhow::{Context, Result};
use enclave_netpolicy::compiler::{compile, CompiledPolicy, RawPolicyBundle};
use enclave_netpolicy::decide::{decide, request_ctx, Decision, EmptyLists, Tier, Verdict};
use enclave_netpolicy::policy::AdminFlags;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use super::{emit_json, is_json, send_managed};
use crate::cli::{
    NetworkAllowArgs, NetworkBlockArgs, NetworkCaAttachArgs, NetworkCaCommand, NetworkCaInitArgs,
    NetworkCaShowArgs, NetworkCeilingCommand, NetworkCeilingSetArgs, NetworkCeilingShowArgs,
    NetworkCommands, NetworkDenyArgs, NetworkDriftArgs, NetworkExplainArgs, NetworkFeedAddArgs,
    NetworkFeedCommand, NetworkLayersCommand, NetworkLearnCommand, NetworkLearnGenerateArgs,
    NetworkLearnShowArgs, NetworkListsChannelArgs, NetworkListsCommand, NetworkListsCreateArgs,
    NetworkListsDeleteArgs, NetworkListsDiffArgs, NetworkListsEntriesArgs, NetworkListsRefreshArgs,
    NetworkListsRollbackArgs, NetworkListsShowArgs, NetworkListsUpdateArgs, NetworkLogArgs,
    NetworkMeshCommand, NetworkModeArgs, NetworkMonitorArgs, NetworkPresetCommand,
    NetworkPresetShowArgs, NetworkProfileCommand, NetworkProfileSaveArgs, NetworkProfileUseArgs,
    NetworkProfilesCommand, NetworkProfilesDeleteArgs, NetworkProfilesSetArgs,
    NetworkProfilesShowArgs, NetworkProjectLayerCommand, NetworkProjectLayerSetArgs,
    NetworkProjectLayerShowArgs, NetworkReportArgs, NetworkRuleCommand, NetworkRuleRemoveArgs,
    NetworkSetArgs, NetworkShowArgs, NetworkSummaryArgs, NetworkSystemLayerClearArgs,
    NetworkSystemLayerCommand, NetworkSystemLayerSetArgs, NetworkValidateArgs,
};

mod ca;
mod ceiling;
mod feeds;
mod layers;
mod learn;
mod lists;
mod mesh;
mod observability;
mod offline;
mod policy;
mod presets;
mod profile;
mod profiles;
mod report;

use ca::{run_ca_attach, run_ca_detach, run_ca_init, run_ca_rotate, run_ca_show, run_ca_status};
use ceiling::{run_ceiling_clear, run_ceiling_set, run_ceiling_show};
use feeds::{run_feed_add, run_feed_list};
use layers::{
    run_project_layer_clear, run_project_layer_set, run_project_layer_show, run_system_layer_clear,
    run_system_layer_set, run_system_layer_show,
};
use learn::{run_learn_generate, run_learn_show};
use lists::{
    run_lists_catalog, run_lists_channel, run_lists_create, run_lists_delete, run_lists_diff,
    run_lists_entries, run_lists_refresh, run_lists_rollback, run_lists_show, run_lists_update,
};
use mesh::{run_mesh_add, run_mesh_list, run_mesh_remove};
use observability::{run_log, run_monitor, run_stats, run_summary};
use offline::{run_explain, run_validate};
use policy::{
    run_allow, run_block, run_deny, run_drift, run_mode, run_rule_remove, run_set, run_show,
};
use presets::{run_preset_list, run_preset_show};
use profile::{run_profile_save, run_profile_use};
use profiles::{run_profiles_catalog, run_profiles_delete, run_profiles_set, run_profiles_show};
use report::run_report;

pub(crate) fn run_network_command(socket: &Path, command: NetworkCommands) -> Result<()> {
    match command {
        NetworkCommands::Validate(args) => run_validate(args),
        NetworkCommands::Explain(args) => run_explain(socket, args),
        NetworkCommands::Monitor(args) => run_monitor(socket, args),
        NetworkCommands::Log(args) => run_log(socket, args),
        NetworkCommands::Summary(args) => run_summary(socket, args),
        NetworkCommands::Stats => run_stats(socket),
        NetworkCommands::Show(args) => run_show(socket, args),
        NetworkCommands::Set(args) => run_set(socket, args),
        NetworkCommands::Allow(args) => run_allow(socket, args),
        NetworkCommands::Deny(args) => run_deny(socket, args),
        NetworkCommands::Rule { command } => match command {
            NetworkRuleCommand::Remove(args) => run_rule_remove(socket, args),
        },
        NetworkCommands::Mode(args) => run_mode(socket, args),
        NetworkCommands::Drift(args) => run_drift(socket, args),
        NetworkCommands::Preset { command } => match command {
            NetworkPresetCommand::List => run_preset_list(),
            NetworkPresetCommand::Show(args) => run_preset_show(args),
        },
        NetworkCommands::Lists { command } => match command {
            NetworkListsCommand::Catalog => run_lists_catalog(socket),
            NetworkListsCommand::Show(args) => run_lists_show(socket, args),
            NetworkListsCommand::Create(args) => run_lists_create(socket, args),
            NetworkListsCommand::Update(args) => run_lists_update(socket, args),
            NetworkListsCommand::Entries(args) => run_lists_entries(socket, args),
            NetworkListsCommand::Channel(args) => run_lists_channel(socket, args),
            NetworkListsCommand::Refresh(args) => run_lists_refresh(socket, args),
            NetworkListsCommand::Delete(args) => run_lists_delete(socket, args),
            NetworkListsCommand::Diff(args) => run_lists_diff(socket, args),
            NetworkListsCommand::Rollback(args) => run_lists_rollback(socket, args),
        },
        NetworkCommands::Learn { command } => match command {
            NetworkLearnCommand::Show(args) => run_learn_show(socket, args),
            NetworkLearnCommand::Generate(args) => run_learn_generate(socket, args),
        },
        NetworkCommands::Profiles { command } => match command {
            NetworkProfilesCommand::Catalog => run_profiles_catalog(socket),
            NetworkProfilesCommand::Show(args) => run_profiles_show(socket, args),
            NetworkProfilesCommand::Set(args) => run_profiles_set(socket, args),
            NetworkProfilesCommand::Delete(args) => run_profiles_delete(socket, args),
        },
        NetworkCommands::Ca { command } => match command {
            NetworkCaCommand::Show(args) => run_ca_show(socket, args),
            NetworkCaCommand::Init(args) => run_ca_init(socket, args),
            NetworkCaCommand::Rotate(args) => run_ca_rotate(socket, args),
            NetworkCaCommand::Status(args) => run_ca_status(socket, args),
            NetworkCaCommand::Attach(args) => run_ca_attach(socket, args),
            NetworkCaCommand::Detach(args) => run_ca_detach(socket, args),
        },
        NetworkCommands::Layers { command } => match command {
            NetworkLayersCommand::System { command } => match command {
                NetworkSystemLayerCommand::Show => run_system_layer_show(socket),
                NetworkSystemLayerCommand::Set(args) => run_system_layer_set(socket, args),
                NetworkSystemLayerCommand::Clear(args) => run_system_layer_clear(socket, args),
            },
            NetworkLayersCommand::Project { command } => match command {
                NetworkProjectLayerCommand::Show(args) => run_project_layer_show(socket, args),
                NetworkProjectLayerCommand::Set(args) => run_project_layer_set(socket, args),
                NetworkProjectLayerCommand::Clear(args) => run_project_layer_clear(socket, args),
            },
        },
        NetworkCommands::Block(args) => run_block(socket, args),
        NetworkCommands::Ceiling { command } => match command {
            NetworkCeilingCommand::Show(args) => run_ceiling_show(socket, args),
            NetworkCeilingCommand::Set(args) => run_ceiling_set(socket, args),
            NetworkCeilingCommand::Clear(args) => run_ceiling_clear(socket, args),
        },
        NetworkCommands::Feed { command } => match command {
            NetworkFeedCommand::List => run_feed_list(socket),
            NetworkFeedCommand::Add(args) => run_feed_add(socket, args),
        },
        NetworkCommands::Profile { command } => match command {
            NetworkProfileCommand::Save(args) => run_profile_save(socket, args),
            NetworkProfileCommand::Use(args) => run_profile_use(socket, args),
        },
        NetworkCommands::Mesh { command } => match command {
            NetworkMeshCommand::List(args) => run_mesh_list(socket, args),
            NetworkMeshCommand::Add(args) => run_mesh_add(socket, args),
            NetworkMeshCommand::Remove(args) => run_mesh_remove(socket, args),
        },
        NetworkCommands::Report(args) => run_report(socket, args),
    }
}

pub(super) fn short_digest(digest: &str) -> &str {
    digest.get(..12).unwrap_or(digest)
}

pub(super) fn policy_error(message: String) -> anyhow::Error {
    anyhow::Error::new(ApiError::new(ErrorCode::InvalidArgument, message))
}

#[cfg(test)]
#[path = "../../../tests/src/commands/network.rs"]
mod tests;
