//! Offline network policy commands: `validate` and `explain` against a file.
//!
//! These never touch the daemon; they compile with default admin flags and
//! evaluate with no lists, so they answer "what would this document do"
//! rather than "what does the running workspace enforce".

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
    NetworkModeArgs, NetworkMonitorArgs, NetworkPresetCommand, NetworkPresetShowArgs,
    NetworkProfileCommand, NetworkProfileSaveArgs, NetworkProfileUseArgs, NetworkProfilesCommand,
    NetworkProfilesDeleteArgs, NetworkProfilesSetArgs, NetworkProfilesShowArgs,
    NetworkProjectLayerCommand, NetworkProjectLayerSetArgs, NetworkProjectLayerShowArgs,
    NetworkReportArgs, NetworkRuleCommand, NetworkRuleRemoveArgs, NetworkSetArgs, NetworkShowArgs,
    NetworkSummaryArgs, NetworkSystemLayerClearArgs, NetworkSystemLayerCommand,
    NetworkSystemLayerSetArgs, NetworkValidateArgs,
};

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
        NetworkCommands::Report(args) => run_report(socket, args),
    }
}

fn run_project_layer_show(socket: &Path, args: NetworkProjectLayerShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.project.show",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response.is_null() {
        println!("no project layer governs {}", args.project);
        return Ok(());
    }
    println!(
        "project layer {} (generation {}):",
        args.project,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    println!(
        "{}",
        serde_json::to_string_pretty(response.get("layer").unwrap_or(&response))?
    );
    Ok(())
}

fn run_project_layer_set(socket: &Path, args: NetworkProjectLayerSetArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let layer: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.layers.project.set",
        json!({ "project": args.project, "layer": layer }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "project layer stored for {} (generation {})",
        args.project,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    Ok(())
}

fn run_project_layer_clear(socket: &Path, args: NetworkProjectLayerShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.project.clear",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("cleared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("project layer cleared for {}", args.project);
    } else {
        println!("no project layer governed {}", args.project);
    }
    Ok(())
}

fn run_block(socket: &Path, args: NetworkBlockArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.block",
        json!({
            "target": args.target,
            "reason": args.reason,
            "approved_by": args.approved_by,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "blocked {} everywhere ({} workspaces re-applied)",
        args.target,
        response
            .get("workspaces")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

fn run_ceiling_show(socket: &Path, args: NetworkCeilingShowArgs) -> Result<()> {
    let ceiling = ceiling_get(socket, &args.project)?;
    if is_json() {
        return emit_json(ceiling);
    }
    println!("{}", serde_json::to_string_pretty(&ceiling)?);
    Ok(())
}

fn run_ceiling_set(socket: &Path, args: NetworkCeilingSetArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "project.ceiling.set",
        json!({
            "project": args.project,
            "denied_presets": args.deny_preset,
            "deny_default_allow": args.deny_default_allow,
            "allow_domains": args.allow_domains,
            "allow_cidrs": args.allow_cidrs,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("updated network ceiling for project {}", args.project);
    Ok(())
}

fn run_ceiling_clear(socket: &Path, args: NetworkCeilingShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "project.ceiling.set",
        json!({
            "project": args.project,
            "denied_presets": [],
            "deny_default_allow": false,
            "allow_domains": [],
            "allow_cidrs": [],
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("cleared network ceiling for project {}", args.project);
    Ok(())
}

fn ceiling_get(socket: &Path, project: &str) -> Result<serde_json::Value> {
    send_managed(socket, "project.ceiling.get", json!({ "project": project }))
}

fn run_feed_list(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.feeds.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let feeds = response
        .get("feeds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if feeds.is_empty() {
        println!("no feed-backed lists");
        return Ok(());
    }
    for feed in &feeds {
        println!(
            "{}: {} ({})",
            feed.get("list").and_then(|v| v.as_str()).unwrap_or("?"),
            feed.get("feed")
                .and_then(|v| v.get("url"))
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            feed.get("feed")
                .and_then(|v| v.get("channel"))
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
        );
    }
    Ok(())
}

fn run_feed_add(socket: &Path, args: NetworkFeedAddArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let feed: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.feeds.set",
        json!({ "list": args.list, "feed": feed }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("feed attached to list {}", args.list);
    Ok(())
}

fn run_profile_save(socket: &Path, args: NetworkProfileSaveArgs) -> Result<()> {
    let policy = match args.file.as_ref() {
        Some(file) => {
            let content = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            match file.extension().and_then(|extension| extension.to_str()) {
                Some("toml") => {
                    let parsed: toml::Value = toml::from_str(&content)
                        .with_context(|| format!("failed to parse {} as TOML", file.display()))?;
                    serde_json::to_value(parsed)?
                }
                _ => serde_json::from_str(&content)
                    .with_context(|| format!("failed to parse {} as JSON", file.display()))?,
            }
        }
        None => {
            let show = send_managed(
                socket,
                "workspace.network.get",
                json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
            )?;
            show.get("policy").cloned().ok_or_else(|| {
                policy_error(format!(
                    "{}/{} has no new-model policy to save",
                    args.sandbox, args.workspace
                ))
            })?
        }
    };
    let response = send_managed(
        socket,
        "workspace.network.profile.save",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "profile": args.name,
            "policy": policy,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "saved profile {} for {}/{}",
        args.name, args.sandbox, args.workspace
    );
    Ok(())
}

fn run_profile_use(socket: &Path, args: NetworkProfileUseArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.profile.use",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "profile": args.name,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "switched {}/{} to profile {} (generation {})",
        args.sandbox,
        args.workspace,
        args.name,
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

fn run_report(socket: &Path, args: NetworkReportArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.report",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "since": args.since,
            "format": "json",
            "top": args.top,
        }),
    )?;
    if is_json() || args.format == "json" {
        return emit_json(response);
    }
    print!("{}", render_report_csv(&response));
    Ok(())
}

/// Render a JSON report as CSV locally (the HTTP API serves CSV
/// natively; the managed client only speaks JSON envelopes).
fn render_report_csv(response: &serde_json::Value) -> String {
    let cell = |value: &serde_json::Value| -> String {
        let text = value.as_str().unwrap_or("").to_string();
        if text.contains([',', '"', '\n']) {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text
        }
    };
    let mut out = format!(
        "# window since={} records={}\nkind,name,count,allowed,denied,bytes_out,bytes_in\n",
        response
            .get("window")
            .and_then(|window| window.get("since"))
            .and_then(|since| since.as_str())
            .unwrap_or(""),
        response.get("total").and_then(|v| v.as_u64()).unwrap_or(0),
    );
    for name in response
        .get("top_names")
        .and_then(|names| names.as_array())
        .cloned()
        .unwrap_or_default()
    {
        out.push_str(&format!(
            "name,{},{},{},{},{},{}\n",
            cell(&name["name"]),
            name["count"].as_u64().unwrap_or(0),
            name["allowed"].as_u64().unwrap_or(0),
            name["denied"].as_u64().unwrap_or(0),
            name["bytes_out"].as_u64().unwrap_or(0),
            name["bytes_in"].as_u64().unwrap_or(0),
        ));
    }
    for rule in response
        .get("rules")
        .and_then(|rules| rules.as_array())
        .cloned()
        .unwrap_or_default()
    {
        out.push_str(&format!(
            "rule,{},{},,,,\n",
            cell(&rule["rule_id"]),
            rule["hits"].as_u64().unwrap_or(0),
        ));
    }
    out
}

fn run_system_layer_show(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.layers.system.show", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    if response.is_null() {
        println!("no system layer governs");
        return Ok(());
    }
    println!(
        "system layer (generation {}):",
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    println!(
        "{}",
        serde_json::to_string_pretty(response.get("layer").unwrap_or(&response))?
    );
    Ok(())
}

fn run_system_layer_set(socket: &Path, args: NetworkSystemLayerSetArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let layer: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.layers.system.set",
        json!({ "layer": layer, "reason": args.reason, "approved_by": args.approved_by }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "system layer stored (generation {})",
        response
            .get("generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    );
    Ok(())
}

fn run_system_layer_clear(socket: &Path, args: NetworkSystemLayerClearArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.layers.system.clear",
        json!({ "reason": args.reason, "approved_by": args.approved_by }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("cleared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("system layer cleared");
    } else {
        println!("no system layer governed");
    }
    Ok(())
}

fn run_ca_show(socket: &Path, args: NetworkCaShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.show",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let pem = response
        .get("certificate_pem")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let sha256 = response
        .get("sha256")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    print!("{pem}");
    if !pem.ends_with('\n') {
        println!();
    }
    println!("sha256: {sha256}");
    Ok(())
}

fn run_ca_init(socket: &Path, args: NetworkCaInitArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.init",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("created")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!("provisioned interception CA for project {}", args.project);
    } else {
        println!(
            "interception CA already exists for project {}",
            args.project
        );
    }
    Ok(())
}

fn run_ca_rotate(socket: &Path, args: NetworkCaInitArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.rotate",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "rotated interception CA for project {} ({} workspaces re-injected)",
        args.project,
        response
            .get("workspaces")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

fn run_ca_status(socket: &Path, args: NetworkCaShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.status",
        json!({ "project": args.project }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if !response
        .get("provisioned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!(
            "no interception CA provisioned for project {}",
            args.project
        );
        return Ok(());
    }
    println!(
        "CA for project {} ({}; {} days left; issuer {})",
        args.project,
        response
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
        response
            .get("days_left")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        if response
            .get("issuer_present")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            "present"
        } else {
            "absent"
        },
    );
    let attached = response
        .get("attached")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if attached.is_empty() {
        println!("attached: none");
    } else {
        println!("attached:");
        for entry in &attached {
            println!(
                "  {}/{}",
                entry.get("sandbox").and_then(|v| v.as_str()).unwrap_or("?"),
                entry
                    .get("workspace")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?"),
            );
        }
    }
    Ok(())
}

fn run_ca_attach(socket: &Path, args: NetworkCaAttachArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.attach",
        json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "attached {}/{} to project CA {}",
        args.sandbox,
        args.workspace,
        response
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
    );
    Ok(())
}

fn run_ca_detach(socket: &Path, args: NetworkCaAttachArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.ca.detach",
        json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    if response
        .get("detached")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        println!(
            "detached {}/{} from its project CA",
            args.sandbox, args.workspace
        );
    } else {
        println!("{}/{} was not attached", args.sandbox, args.workspace);
    }
    Ok(())
}

fn run_lists_diff(socket: &Path, args: NetworkListsDiffArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.diff",
        json!({ "name": args.name, "from": args.from, "to": args.to }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    for entry in response
        .get("added")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!("+ {}", entry.as_str().unwrap_or("?"));
    }
    for entry in response
        .get("removed")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!("- {}", entry.as_str().unwrap_or("?"));
    }
    if response
        .get("added_truncated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || response
            .get("removed_truncated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        println!("(truncated at 1000 entries per side)");
    }
    Ok(())
}

fn run_lists_rollback(socket: &Path, args: NetworkListsRollbackArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.rollback",
        json!({ "name": args.name, "version": args.version, "channel": args.channel }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "rolled back list {} ({}) to version {}",
        args.name,
        response
            .get("channel")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
        args.version,
    );
    Ok(())
}

fn run_monitor(socket: &Path, args: NetworkMonitorArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.monitor",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "on": args.state == "on",
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let on = response
        .get("monitor")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(args.state == "on");
    let resolver = response
        .get("resolver")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?");
    if on {
        println!(
            "monitor DNS enabled for {}/{} (resolver {resolver})",
            args.sandbox, args.workspace
        );
    } else {
        println!(
            "monitor DNS disabled for {}/{}",
            args.sandbox, args.workspace
        );
    }
    Ok(())
}

fn run_log(socket: &Path, args: NetworkLogArgs) -> Result<()> {
    let mut since_seq = args.since_seq;
    loop {
        let response = send_managed(
            socket,
            "network.log",
            json!({
                "sandbox": args.sandbox,
                "workspace": args.workspace,
                "verdict": args.verdict,
                "name": args.name,
                "since": args.since,
                "since_seq": since_seq,
                "limit": args.limit,
            }),
        )?;
        if is_json() && !args.follow {
            return emit_json(response);
        }
        let mut entries = response
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        entries.sort_by_key(|entry| entry.get("seq").and_then(serde_json::Value::as_u64));
        if is_json() {
            for entry in &entries {
                println!("{}", serde_json::to_string(entry)?);
            }
        } else if entries.is_empty() && since_seq.is_none() && args.since.is_none() {
            println!("no decision log entries");
        } else {
            for entry in &entries {
                println!("{}", render_log_entry(entry));
            }
        }
        if !args.follow {
            return Ok(());
        }
        since_seq = entries
            .iter()
            .filter_map(|entry| entry.get("seq").and_then(serde_json::Value::as_u64))
            .max()
            .or(since_seq);
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn render_log_entry(entry: &serde_json::Value) -> String {
    let get = |key: &str| entry.get(key).and_then(serde_json::Value::as_str);
    format!(
        "{} {} {} {} {}",
        get("ts").unwrap_or("?"),
        get("tier").unwrap_or("?"),
        get("verdict").unwrap_or("?"),
        get("name").unwrap_or("?"),
        get("workspace").unwrap_or("-"),
    )
}

fn run_stats(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.stats", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    if !response
        .get("running")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
    {
        println!("netd is not running");
        return Ok(());
    }
    let stats = response.get("stats").cloned().unwrap_or(Value::Null);
    let get = |key: &str| {
        stats
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    println!(
        "dns: {} queries ({} forwarded, {} cache hits, {} policy denies)",
        get("queries"),
        get("forwarded"),
        get("cache_hits"),
        get("denied_policy"),
    );
    println!(
        "proxy: {} spliced, {} denied, {} http requests ({} denied)",
        get("proxied"),
        get("proxy_denied"),
        get("http_requests"),
        get("http_denied"),
    );
    println!(
        "drops: {} malformed, {} rebinding, {} refused inserts, {} upstream errors",
        get("dropped_malformed"),
        get("denied_rebinding"),
        get("insert_refused"),
        get("upstream_errors"),
    );
    Ok(())
}

fn run_summary(socket: &Path, args: NetworkSummaryArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.summary",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "top": args.top,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let get = |key: &str| response.get(key).and_then(serde_json::Value::as_u64);
    println!(
        "{} decisions ({} allowed, {} denied, {} would-deny)",
        get("total").unwrap_or(0),
        get("allowed").unwrap_or(0),
        get("denied").unwrap_or(0),
        get("would_deny").unwrap_or(0),
    );
    if let Some(names) = response
        .get("top_names")
        .and_then(serde_json::Value::as_array)
    {
        for name in names {
            println!(
                "  {} x{} ({} denied)",
                name.get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?"),
                name.get("count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                name.get("denied")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
        }
    }
    if let Some(rules) = response.get("rules").and_then(serde_json::Value::as_array) {
        if !rules.is_empty() {
            println!("rules:");
            for rule in rules {
                println!(
                    "  {} x{}",
                    rule.get("rule_id").and_then(|v| v.as_str()).unwrap_or("?"),
                    rule.get("hits")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                );
            }
        }
    }
    if let Some(unused) = response
        .get("unused_rules")
        .and_then(serde_json::Value::as_array)
    {
        if !unused.is_empty() {
            println!("unused rules (zero hits; candidates for removal):");
            for rule in unused {
                println!(
                    "  {} [{}]",
                    rule.get("rule_id").and_then(|v| v.as_str()).unwrap_or("?"),
                    rule.get("layer").and_then(|v| v.as_str()).unwrap_or("?"),
                );
            }
        }
    }
    if let Some(lists) = response
        .get("never_hit_lists")
        .and_then(serde_json::Value::as_array)
    {
        if !lists.is_empty() {
            println!("never-hit allow lists:");
            for list in lists {
                println!("  {}", list.as_str().unwrap_or("?"));
            }
        }
    }
    Ok(())
}

fn run_show(socket: &Path, args: NetworkShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.get",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "effective": args.effective,
            "report": args.report,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let Some(policy) = response.get("policy") else {
        println!(
            "{}/{} has no new-model network policy (legacy model)",
            args.sandbox, args.workspace
        );
        return Ok(());
    };
    let get = |key: &str| {
        policy
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("?")
    };
    println!(
        "{}/{}: generation {}, mode {}, default {}",
        args.sandbox,
        args.workspace,
        policy
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        get("mode"),
        get("default"),
    );
    if let Some(preset) = policy.get("preset").and_then(|value| value.as_object()) {
        println!(
            "preset: {} v{}",
            preset
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            preset
                .get("version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        );
    }
    let rules = policy
        .get("rules")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if rules.is_empty() {
        println!("rules: none");
    } else {
        println!("rules:");
        for rule in &rules {
            println!("  {}", render_rule(rule));
        }
    }
    if let Some(applied) = response.get("applied").and_then(|value| value.as_object()) {
        println!(
            "applied: generation {}, backend {}, at {}",
            applied
                .get("generation")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            applied
                .get("backend")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            applied
                .get("applied_at")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    if let Some(drift) = response
        .get("preset_drift")
        .and_then(|value| value.as_object())
    {
        println!(
            "drift: preset {} moved v{} -> {}",
            drift
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            drift
                .get("applied_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            drift
                .get("current_version")
                .map(|value| value.to_string())
                .unwrap_or_else(|| "removed".to_string()),
        );
    }
    if let Some(effective) = response
        .get("effective")
        .and_then(|value| value.as_object())
    {
        println!(
            "effective default: {}",
            effective
                .get("default")
                .and_then(|value| value.as_str())
                .unwrap_or("?")
        );
        if let Some(rules) = effective.get("rules").and_then(|value| value.as_array()) {
            for rule in rules {
                println!(
                    "  {} {} {} ({}){}",
                    rule.get("id")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("action")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("tier")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("layer")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    if rule
                        .get("expired")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false)
                    {
                        " [expired]"
                    } else {
                        ""
                    },
                );
            }
        }
    }
    if let Some(report) = response.get("report").and_then(|value| value.as_object()) {
        println!(
            "digest: {}",
            report
                .get("digest")
                .and_then(|value| value.as_str())
                .unwrap_or("?")
        );
        if let Some(diagnostics) = report.get("diagnostics").and_then(|value| value.as_array()) {
            for diagnostic in diagnostics {
                println!(
                    "  [{}] {}: {}",
                    diagnostic
                        .get("severity")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    diagnostic
                        .get("code")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    diagnostic
                        .get("message")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                );
            }
        }
    }
    Ok(())
}

fn render_rule(rule: &serde_json::Value) -> String {
    let id = rule
        .get("id")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    let action = rule
        .get("action")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    let mut parts = vec![format!("{id} {action}")];
    for (key, label) in [("domains", "domains"), ("urls", "urls"), ("cidrs", "cidrs")] {
        if let Some(items) = rule.get(key).and_then(|value| value.as_array()) {
            if !items.is_empty() {
                let joined = items
                    .iter()
                    .filter_map(|value| {
                        value
                            .as_str()
                            .map(str::to_string)
                            .or_else(|| Some(value.to_string()))
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                parts.push(format!("{label}=[{joined}]"));
            }
        }
    }
    if let Some(ports) = rule.get("ports").and_then(|value| value.as_array()) {
        if !ports.is_empty() {
            let joined = ports
                .iter()
                .map(|port| port.to_string().replace('"', ""))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("ports=[{joined}]"));
        }
    }
    parts.join(" ")
}

fn run_set(socket: &Path, args: NetworkSetArgs) -> Result<()> {
    let (policy, preset_ref) = match (args.preset, args.file) {
        (Some(name), None) => {
            let response = send_managed(
                socket,
                "workspace.network.set",
                json!({
                    "sandbox": args.sandbox,
                    "workspace": args.workspace,
                    "preset": name,
                }),
            )?;
            return report_set(&args.sandbox, &args.workspace, &response);
        }
        (None, Some(file)) => {
            let (bundle, provenance) = parse_policy_file(&file)?;
            let policy = serde_json::to_value(&bundle).expect("bundle serializes");
            let preset_ref = provenance.map(
                |provenance| json!({ "name": provenance.name, "version": provenance.version }),
            );
            (policy, preset_ref)
        }
        _ => unreachable!("clap requires exactly one of --preset and --file"),
    };
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
        "policy": policy,
    });
    if let Some(preset_ref) = preset_ref {
        params["preset_ref"] = preset_ref;
    }
    let response = send_managed(socket, "workspace.network.set", params)?;
    report_set(&args.sandbox, &args.workspace, &response)
}

fn report_set(sandbox: &str, workspace: &str, response: &serde_json::Value) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{sandbox}/{workspace}: policy generation {} applied (backend {})",
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        response
            .get("backend")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
    );
    Ok(())
}

fn run_allow(socket: &Path, args: NetworkAllowArgs) -> Result<()> {
    let rule = build_rule(RuleParts {
        action: "allow",
        id: args.id,
        domains: args.domains,
        urls: args.url,
        cidrs: args.cidr,
        ports: args.port,
        protocol: args.protocol,
        methods: args.method,
        comment: args.comment,
        for_: args.for_,
        labels: args.label,
        enforcement: args.enforcement,
    })?;
    let response = send_managed(
        socket,
        "workspace.network.rules.add",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule": rule,
        }),
    )?;
    report_rule_change(&args.sandbox, &args.workspace, "allowed", &response)
}

fn run_deny(socket: &Path, args: NetworkDenyArgs) -> Result<()> {
    let rule = build_rule(RuleParts {
        action: "deny",
        id: args.id,
        domains: args.domains,
        urls: args.url,
        cidrs: args.cidr,
        ports: args.port,
        protocol: args.protocol,
        methods: args.method,
        comment: args.comment,
        for_: args.for_,
        labels: args.label,
        enforcement: args.enforcement,
    })?;
    let response = send_managed(
        socket,
        "workspace.network.rules.add",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule": rule,
        }),
    )?;
    report_rule_change(&args.sandbox, &args.workspace, "denied", &response)
}

struct RuleParts {
    action: &'static str,
    id: Option<String>,
    domains: Vec<String>,
    urls: Vec<String>,
    cidrs: Vec<String>,
    ports: Vec<u16>,
    protocol: Option<String>,
    methods: Vec<String>,
    comment: Option<String>,
    for_: Option<String>,
    labels: Vec<String>,
    enforcement: Option<String>,
}

fn build_rule(parts: RuleParts) -> Result<serde_json::Value> {
    if parts.domains.is_empty() && parts.urls.is_empty() && parts.cidrs.is_empty() {
        return Err(policy_error(
            "allow/deny needs at least one domain, --url, or --cidr".to_string(),
        ));
    }
    let expires_at = parts
        .for_
        .map(|duration| {
            let seconds = parse_duration(&duration)?;
            let at = chrono::Utc::now() + chrono::Duration::seconds(seconds);
            Ok::<_, anyhow::Error>(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        })
        .transpose()?;
    let mut labels = serde_json::Map::new();
    for label in &parts.labels {
        let (key, value) = label
            .split_once('=')
            .ok_or_else(|| policy_error(format!("bad --label '{label}'; use key=value")))?;
        if key.is_empty() {
            return Err(policy_error(format!(
                "bad --label '{label}'; use key=value"
            )));
        }
        labels.insert(
            key.to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
    Ok(json!({
        "id": parts.id,
        "action": parts.action,
        "domains": parts.domains,
        "urls": parts.urls,
        "cidrs": parts.cidrs,
        "ports": parts.ports,
        "protocol": parts.protocol,
        "methods": parts.methods,
        "comment": parts.comment,
        "expires_at": expires_at,
        "labels": labels,
        "enforcement": parts.enforcement,
    }))
}

fn parse_duration(text: &str) -> Result<i64> {
    let (number, unit) = text.split_at(
        text.find(|character: char| !character.is_ascii_digit())
            .ok_or_else(|| {
                policy_error(format!("bad duration '{text}'; use like 15m, 1h, 30s, 2d"))
            })?,
    );
    let number: i64 = number
        .parse()
        .map_err(|_| policy_error(format!("bad duration '{text}'; use like 15m, 1h, 30s, 2d")))?;
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => {
            return Err(policy_error(format!(
                "bad duration '{text}'; use like 15m, 1h, 30s, 2d"
            )))
        }
    };
    Ok(number * factor)
}

fn report_rule_change(
    sandbox: &str,
    workspace: &str,
    verb: &str,
    response: &serde_json::Value,
) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{sandbox}/{workspace}: {verb} (rule {}, generation {})",
        response
            .get("rule_id")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

fn run_rule_remove(socket: &Path, args: NetworkRuleRemoveArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.rules.remove",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule_id": args.id,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}/{}: removed rule {} (generation {})",
        args.sandbox,
        args.workspace,
        args.id,
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

fn run_mode(socket: &Path, args: NetworkModeArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.mode",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "mode": args.mode,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}/{}: mode {} (generation {})",
        args.sandbox,
        args.workspace,
        args.mode,
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

fn run_drift(socket: &Path, args: NetworkDriftArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.get",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    match response.get("preset_drift") {
        Some(drift) => println!(
            "{}/{}: preset {} drifted (applied v{}, shipping {})",
            args.sandbox,
            args.workspace,
            drift
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            drift
                .get("applied_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            drift
                .get("current_version")
                .map(|value| value.to_string())
                .unwrap_or_else(|| "removed".to_string()),
        ),
        None => println!("{}/{}: no preset drift", args.sandbox, args.workspace),
    }
    match response.get("template_drift") {
        Some(drift) if !drift.is_null() => {
            let drifted = drift
                .get("drifted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let moved = drift
                .get("digest_moved")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if drifted || moved {
                println!(
                    "{}/{}: template {} drifted (pinned {}, latest {}{})",
                    args.sandbox,
                    args.workspace,
                    drift
                        .get("template")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?"),
                    drift.get("pinned").and_then(|v| v.as_str()).unwrap_or("?"),
                    drift.get("latest").and_then(|v| v.as_str()).unwrap_or("?"),
                    if moved { "; pinned content moved" } else { "" },
                );
            } else {
                println!(
                    "{}/{}: template pinned (no drift)",
                    args.sandbox, args.workspace
                );
            }
        }
        _ => println!("{}/{}: no template pinned", args.sandbox, args.workspace),
    }
    Ok(())
}

fn run_preset_list() -> Result<()> {
    let presets = enclave_netpolicy::preset::PRESETS;
    if is_json() {
        let entries: Vec<_> = presets
            .iter()
            .map(|preset| {
                json!({
                    "name": preset.name,
                    "version": preset.version,
                    "description": preset.description,
                })
            })
            .collect();
        return emit_json(json!(entries));
    }
    for preset in presets {
        println!(
            "{} v{} - {}",
            preset.name, preset.version, preset.description
        );
    }
    Ok(())
}

fn run_preset_show(args: NetworkPresetShowArgs) -> Result<()> {
    let Some(preset) = enclave_netpolicy::preset::preset(&args.name) else {
        return Err(policy_error(format!("unknown preset '{}'", args.name)));
    };
    let bundle = (preset.bundle)();
    if is_json() {
        return emit_json(json!({
            "name": preset.name,
            "version": preset.version,
            "description": preset.description,
            "policy": bundle,
        }));
    }
    println!(
        "{} v{} - {}",
        preset.name, preset.version, preset.description
    );
    if let Some(layer) = bundle
        .layers
        .get(&enclave_netpolicy::policy::Layer::Workspace)
    {
        println!("default: {:?}", layer.default);
        for rule in &layer.rules {
            println!(
                "  {}",
                render_rule(&serde_json::to_value(rule).expect("rule json"))
            );
        }
    }
    Ok(())
}

fn run_validate(args: NetworkValidateArgs) -> Result<()> {
    let (bundle, _provenance) = parse_policy_file(&args.file)?;
    match compile_bundle(bundle) {
        Ok(compiled) => {
            let warnings: Vec<_> = compiled
                .report
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.severity == enclave_netpolicy::compiler::Severity::Warning
                })
                .collect();
            if is_json() {
                return emit_json(json!({
                    "valid": true,
                    "file": args.file,
                    "digest": compiled.report.digest,
                    "report": compiled.report,
                }));
            }
            println!(
                "{} is valid (digest {})",
                args.file.display(),
                short_digest(&compiled.report.digest)
            );
            for warning in warnings {
                println!("warning [{}]: {}", warning.code, warning.message);
            }
            Ok(())
        }
        Err(error) => {
            if is_json() {
                emit_json(json!({
                    "valid": false,
                    "file": args.file,
                    "error": error.to_string(),
                }))?;
                std::process::exit(2);
            }
            Err(policy_error(error.to_string()))
        }
    }
}

fn run_explain(socket: &Path, args: NetworkExplainArgs) -> Result<()> {
    if let Some(file) = args.file.as_ref() {
        return run_explain_file(file, &args);
    }
    let [sandbox, workspace, target] = args.parts.as_slice() else {
        return Err(policy_error(
            "explain needs sandbox, workspace, and target (or --file with a target)".to_string(),
        ));
    };
    let response = send_managed(
        socket,
        "workspace.network.explain",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "target": target,
            "method": args.method,
            "port": args.port,
            "ip": args.ip,
            "tier": args.tier,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let decision: Decision = serde_json::from_value(
        response
            .get("decision")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .with_context(|| "daemon returned an undecodable decision")?;
    print!("{}", render_decision_text(&decision));
    Ok(())
}

fn run_explain_file(file: &Path, args: &NetworkExplainArgs) -> Result<()> {
    let [target] = args.parts.as_slice() else {
        return Err(policy_error(
            "explain --file takes exactly one target".to_string(),
        ));
    };
    let (bundle, _provenance) = parse_policy_file(file)?;
    let compiled = compile_bundle(bundle).map_err(|error| policy_error(error.to_string()))?;
    let ctx = request_ctx(
        target,
        args.method.as_deref(),
        args.port,
        args.ip,
        args.tier.as_deref(),
    )
    .map_err(|error| policy_error(error.to_string()))?;
    let lists = EmptyLists;
    let decision = decide(&compiled.policy, &ctx, &lists);
    if is_json() {
        return emit_json(json!({
            "decision": decision,
            "digest": compiled.report.digest,
        }));
    }
    let rendered = render_decision_text(&decision);
    print!("{rendered}");
    Ok(())
}

fn parse_policy_file(
    path: &Path,
) -> Result<(
    RawPolicyBundle,
    Option<enclave_netpolicy::policy_file::PresetProvenance>,
)> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => {
            let file: enclave_netpolicy::policy_file::RawPolicyFile = toml::from_str(&content)
                .with_context(|| format!("failed to parse {} as TOML", path.display()))?;
            file.into_bundle()
                .map_err(|error| policy_error(format!("{}: {error}", path.display())))
        }
        Some("json") => {
            let bundle = serde_json::from_str(&content)
                .with_context(|| format!("failed to parse {} as JSON", path.display()))?;
            Ok((bundle, None))
        }
        other => Err(policy_error(format!(
            "unsupported policy file extension {other:?}; use .toml or .json"
        ))),
    }
}

fn compile_bundle(bundle: RawPolicyBundle) -> Result<CompiledPolicy, String> {
    compile(bundle, AdminFlags::default()).map_err(|error| error.to_string())
}

fn render_decision_text(decision: &Decision) -> String {
    let mut out = String::new();
    let verdict = match decision.verdict {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
    };
    let tier = match decision.tier {
        Tier::T1 => "T1",
        Tier::T2 => "T2",
        Tier::T3 => "T3",
        Tier::T4 => "T4",
    };
    let layer = decision
        .terminal
        .layer
        .map(|layer| format!(" [{layer:?}]"))
        .unwrap_or_default()
        .to_lowercase();
    out.push_str(&format!(
        "{verdict} ({tier}) rule '{}'{layer}\n",
        decision.terminal.rule_id
    ));
    for step in &decision.path {
        out.push_str(&format!("  {}: {}\n", step.step, step.result));
    }
    for note in &decision.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    out
}

fn short_digest(digest: &str) -> &str {
    digest.get(..12).unwrap_or(digest)
}

fn policy_error(message: String) -> anyhow::Error {
    anyhow::Error::new(ApiError::new(ErrorCode::InvalidArgument, message))
}

fn run_lists_catalog(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.lists.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let lists = response
        .get("lists")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if lists.is_empty() {
        println!("no lists");
        return Ok(());
    }
    for list in lists {
        let channels = list
            .get("channels")
            .and_then(|value| value.as_object())
            .map(|channels| {
                channels
                    .iter()
                    .map(|(channel, version)| format!("{channel}={version}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        println!(
            "{} ({} version{}, {} entries){}",
            list.get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            list.get("versions")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if list
                .get("versions")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
                == 1
            {
                ""
            } else {
                "s"
            },
            list.get("entries")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if list
                .get("builtin")
                .and_then(|value| value.as_bool())
                .unwrap_or(false)
            {
                " [built-in]"
            } else {
                ""
            },
        );
        if !channels.is_empty() {
            println!("  channels: {channels}");
        }
        if let Some(feed) = list.get("feed").and_then(|value| value.as_str()) {
            println!("  feed: {feed}");
        }
    }
    Ok(())
}

fn run_lists_show(socket: &Path, args: NetworkListsShowArgs) -> Result<()> {
    let response = send_managed(socket, "network.lists.show", json!({ "name": args.name }))?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{} ({}):",
        args.name,
        response
            .get("format")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
    );
    for version in response
        .get("versions")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!(
            "  v{}: {} entries, digest {} ({})",
            version
                .get("version")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            version
                .get("entries")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            version
                .get("digest")
                .and_then(|value| value.as_str())
                .map(short_digest)
                .unwrap_or("?"),
            version
                .get("created_at")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    if let Some(channels) = response.get("channels").and_then(|value| value.as_object()) {
        for (channel, version) in channels {
            println!("  channel {channel}: v{version}");
        }
    }
    if let Some(feed) = response.get("feed") {
        if !feed.is_null() {
            println!(
                "  feed: {}",
                feed.get("url")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?")
            );
        }
    }
    Ok(())
}

fn lists_text(file: Option<std::path::PathBuf>, text: Option<String>) -> Result<String> {
    match (file, text) {
        (Some(path), None) => std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display())),
        (None, Some(text)) => Ok(text),
        _ => unreachable!("clap requires exactly one of --file and --text"),
    }
}

fn report_list_version(name: &str, response: &serde_json::Value) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{name}: version {} ({} entries, digest {})",
        response
            .get("version")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
        response
            .get("entries")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
        response
            .get("digest")
            .and_then(|value| value.as_str())
            .map(short_digest)
            .unwrap_or("?"),
    );
    Ok(())
}

fn run_lists_create(socket: &Path, args: NetworkListsCreateArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let mut params = json!({
        "name": args.name,
        "format": args.format,
        "text": text,
        "strict": args.strict,
    });
    if let Some(url) = args.feed_url {
        if args.feed_key.is_none() && args.feed_digest.is_none() {
            return Err(policy_error(
                "--feed-url needs --feed-key or --feed-digest: feeds without trust are refused"
                    .to_string(),
            ));
        }
        params["feed"] = json!({
            "url": url,
            "format": args.feed_format,
            "channel": args.feed_channel,
            "refresh_secs": args.feed_refresh,
            "minisign_key": args.feed_key,
            "digest": args.feed_digest,
        });
    }
    let response = send_managed(socket, "network.lists.create", params)?;
    report_list_version(&args.name, &response)
}

fn run_lists_update(socket: &Path, args: NetworkListsUpdateArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let response = send_managed(
        socket,
        "network.lists.version",
        json!({
            "name": args.name,
            "format": args.format,
            "text": text,
            "strict": args.strict,
        }),
    )?;
    report_list_version(&args.name, &response)
}

fn run_lists_entries(socket: &Path, args: NetworkListsEntriesArgs) -> Result<()> {
    if args.add.is_empty() && args.remove.is_empty() {
        return Err(policy_error(
            "nothing to change: pass --add and/or --remove".to_string(),
        ));
    }
    let response = send_managed(
        socket,
        "network.lists.entries",
        json!({
            "name": args.name,
            "add": args.add,
            "remove": args.remove,
            "strict": args.strict,
        }),
    )?;
    report_list_version(&args.name, &response)
}

fn run_lists_channel(socket: &Path, args: NetworkListsChannelArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.channel",
        json!({
            "name": args.name,
            "channel": args.channel,
            "version": args.version,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: channel {} now at v{} (consumers re-pushed)",
        args.name, args.channel, args.version,
    );
    Ok(())
}

fn run_lists_refresh(socket: &Path, args: NetworkListsRefreshArgs) -> Result<()> {
    let mut params = json!({});
    if let Some(name) = &args.name {
        params["name"] = json!(name);
    }
    let response = send_managed(socket, "network.lists.refresh", params)?;
    if is_json() {
        return emit_json(response);
    }
    if args.name.is_some() {
        report_refresh_outcome(&response);
        return Ok(());
    }
    for outcome in response
        .get("refreshed")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        report_refresh_outcome(&outcome);
    }
    Ok(())
}

fn report_refresh_outcome(outcome: &serde_json::Value) {
    let name = outcome
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    match outcome.get("version").and_then(|value| value.as_str()) {
        Some(version) => println!("{name}: refreshed to v{version}"),
        None if outcome
            .get("kept_last_good")
            .and_then(|value| value.as_bool())
            .unwrap_or(false) =>
        {
            println!(
                "{name}: kept last-good ({})",
                outcome
                    .get("error")
                    .and_then(|value| value.as_str())
                    .unwrap_or("no change")
            );
        }
        None => println!("{name}: no change"),
    }
}

fn run_learn_show(socket: &Path, args: NetworkLearnShowArgs) -> Result<()> {
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
    });
    if let Some(top) = args.top {
        params["top"] = json!(top);
    }
    if let Some(limit) = args.limit {
        params["limit"] = json!(limit);
    }
    let response = send_managed(socket, "network.learn.show", params)?;
    if is_json() {
        return emit_json(response);
    }
    let names = response
        .get("names")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if names.is_empty() {
        println!("{}/{}: no observations", args.sandbox, args.workspace);
        return Ok(());
    }
    for name in names {
        let ports = name
            .get("ports")
            .and_then(|value| value.as_array())
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|port| port.as_u64().map(|port| port.to_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        println!(
            "{}: {} hits ({} allow, {} deny, {} would-deny){}",
            name.get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            name.get("hits")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("allowed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("denied")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("would_deny")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if ports.is_empty() {
                String::new()
            } else {
                format!(" ports {ports}")
            },
        );
    }
    Ok(())
}

fn run_learn_generate(socket: &Path, args: NetworkLearnGenerateArgs) -> Result<()> {
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
    });
    if let Some(verdict) = &args.verdict {
        params["verdict"] = json!(verdict);
    }
    if let Some(min_hits) = args.min_hits {
        params["min_hits"] = json!(min_hits);
    }
    if let Some(top) = args.top {
        params["top"] = json!(top);
    }
    if let Some(limit) = args.limit {
        params["limit"] = json!(limit);
    }
    if let Some(granularity) = &args.granularity {
        params["granularity"] = json!(granularity);
    }
    if let Some(merge) = args.merge {
        params["merge"] = json!(merge);
    }
    if let Some(exclude) = &args.exclude_list {
        params["exclude"] = json!(exclude);
    }
    let response = send_managed(socket, "network.learn.generate", params)?;
    if let Some(output) = &args.output {
        let rules = response
            .get("rules")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        let fragment = crate::network::learn::render_fragment(&rules);
        std::fs::write(output, fragment)
            .with_context(|| format!("failed to write {}", output.display()))?;
        if !is_json() {
            println!("wrote {} ({} rules)", output.display(), rules.len());
        }
        return Ok(());
    }
    if args.text {
        print!(
            "{}",
            response
                .get("text")
                .and_then(|value| value.as_str())
                .unwrap_or("")
        );
        return Ok(());
    }
    if is_json() {
        return emit_json(response);
    }
    let names = response
        .get("names")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if names.is_empty() {
        println!("{}/{}: nothing to generate", args.sandbox, args.workspace);
        return Ok(());
    }
    println!("names:");
    for name in &names {
        println!("  {}", name.as_str().unwrap_or("?"));
    }
    println!("rules:");
    for rule in response
        .get("rules")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let ports = rule
            .get("ports")
            .and_then(|value| value.as_array())
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|port| port.as_u64().map(|port| port.to_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let matcher = ["domains", "urls"]
            .iter()
            .filter_map(|key| {
                rule.get(key)
                    .and_then(|value| value.as_array())
                    .and_then(|values| values.first())
                    .and_then(|value| value.as_str())
            })
            .next()
            .unwrap_or("?");
        println!(
            "  {}: allow {}{}",
            rule.get("id")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            matcher,
            if ports.is_empty() {
                String::new()
            } else {
                format!(" ports {ports}")
            },
        );
    }
    let excluded = response
        .get("excluded")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if !excluded.is_empty() {
        println!("excluded:");
        for entry in &excluded {
            println!(
                "  {}: {}",
                entry
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?"),
                entry
                    .get("reason")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?"),
            );
        }
    }
    Ok(())
}

fn run_profiles_catalog(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.profiles.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let profiles = response
        .get("profiles")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if profiles.is_empty() {
        println!("no profiles");
        return Ok(());
    }
    for profile in profiles {
        println!(
            "{} ({} lists){}",
            profile
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            profile
                .get("lists")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            profile
                .get("description")
                .and_then(|value| value.as_str())
                .filter(|description| !description.is_empty())
                .map(|description| format!(": {description}"))
                .unwrap_or_default(),
        );
    }
    Ok(())
}

fn run_profiles_show(socket: &Path, args: NetworkProfilesShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.profiles.show",
        json!({ "name": args.name }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("{}:", args.name);
    for list in response
        .get("lists")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!(
            "  {} {}",
            list.get("use")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            list.get("action")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    Ok(())
}

fn run_profiles_set(socket: &Path, args: NetworkProfilesSetArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let doc: serde_json::Value =
        serde_json::from_str(&text).with_context(|| "profile document must be JSON".to_string())?;
    let mut params = json!({ "name": args.name });
    if let Some(description) = doc.get("description") {
        params["description"] = description.clone();
    }
    if let Some(lists) = doc.get("lists") {
        params["lists"] = lists.clone();
    }
    let response = send_managed(socket, "network.profiles.write", params)?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: profile set ({} lists)",
        args.name,
        response
            .get("lists")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

fn run_profiles_delete(socket: &Path, args: NetworkProfilesDeleteArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.profiles.delete",
        json!({ "name": args.name }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("{}: profile deleted", args.name);
    Ok(())
}

fn run_lists_delete(socket: &Path, args: NetworkListsDeleteArgs) -> Result<()> {
    if let Some(version) = args.version {
        let response = send_managed(
            socket,
            "network.lists.delete_version",
            json!({ "name": args.name, "version": version }),
        )?;
        if is_json() {
            return emit_json(response);
        }
        println!("{}: deleted version {version}", args.name);
        return Ok(());
    }
    let response = send_managed(socket, "network.lists.delete", json!({ "name": args.name }))?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: deleted ({} versions)",
        args.name,
        response
            .get("deleted_versions")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/commands/network.rs"]
mod tests;
