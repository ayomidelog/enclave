//! The daemon-side workspace request handlers.
//!
//! The requests are grouped by what they act on: creating a workspace, driving one
//! through its lifecycle, changing its definition, moving data in and out, and
//! wiping every workspace on the host.

use super::*;
use crate::workspace::WorkspaceStatus;

mod batch;
mod batch_driver;
mod clone;
mod create;
mod definition;
mod lifecycle;
mod transfer;
mod wipe;

pub(super) use batch::dispatch_workspace_start_many;
#[cfg(test)]
pub(super) use batch::existing_workspace_update;
pub(super) use clone::dispatch_workspace_clone;
pub(super) use create::dispatch_workspace_create;
pub(super) use definition::{
    dispatch_workspace_list, dispatch_workspace_resize, dispatch_workspace_update,
};
pub(super) use lifecycle::dispatch_workspace_target;
pub(super) use transfer::{
    dispatch_workspace_command_begin, dispatch_workspace_command_end, dispatch_workspace_cp,
    dispatch_workspace_exec, dispatch_workspace_exec_cancel, dispatch_workspace_jobs_list,
    dispatch_workspace_logs,
};
pub(super) use wipe::dispatch_workspace_wipe;

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_get(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace)?;
    let workspace_path = std::path::Path::new(&metadata.workspace_path);
    let policy = crate::network::policy::WorkspaceNetworkPolicy::read(workspace_path)?;
    let mut value = serde_json::to_value(policy)?;
    // Preset drift rides the show path: a document whose preset moved
    // reports it here instead of silently inheriting new contents.
    if let Some(doc) = crate::network::policy_doc::read_doc(workspace_path)? {
        if let Some(drift) = crate::network::policy_doc::preset_drift(&doc) {
            value["preset_drift"] = serde_json::to_value(drift)?;
        }
        let layer = doc
            .bundle
            .layers
            .get(&enclave_netpolicy::policy::Layer::Workspace);
        value["policy"] = serde_json::json!({
            "generation": doc.generation,
            "preset": doc.preset,
            "mode": doc.bundle.mode,
            "default": layer.and_then(|layer| layer.default),
            "rules": layer.map(|layer| layer.rules.clone()).unwrap_or_default(),
            "ingress": layer.map(|layer| &layer.ingress),
            "tls": doc.bundle.tls,
        });
        value["applied"] = match crate::network::policy_doc::read_applied(workspace_path)? {
            Some(applied) => serde_json::to_value(applied)?,
            None => Value::Null,
        };
        value["system"] = match crate::network::layers::read_system(&config.state_dir)? {
            Some(doc) => serde_json::to_value(doc)?,
            None => Value::Null,
        };
        value["profiles"] =
            serde_json::to_value(crate::network::policy_doc::list_profiles(workspace_path))?;
        value["template_drift"] = workspace::template_network_drift(&config.state_dir, &metadata);
        if params
            .get("effective")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || params
                .get("report")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            let mut expanded = doc.bundle.clone();
            // Effective means enforced: merge governance like the
            // apply path so show never disagrees with the kernel.
            let governance = crate::network::layers::governance_for_workspace(
                &config.state_dir,
                workspace_path,
            )?;
            crate::network::layers::merge_governance(
                &config.state_dir,
                &mut expanded,
                &governance.project,
                governance.template.as_ref(),
            )?;
            crate::network::profiles::expand_profiles(&config.state_dir, &mut expanded).map_err(
                |error| anyhow::anyhow!("stored policy profiles no longer expand: {error:#}"),
            )?;
            let compiled = enclave_netpolicy::compiler::compile(
                expanded,
                enclave_netpolicy::policy::AdminFlags::default(),
            )
            .map_err(|error| anyhow::anyhow!("stored policy no longer compiles: {error}"))?;
            if params
                .get("effective")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                value["effective"] = serde_json::json!({
                    "default": compiled.policy.effective_default(),
                    "rules": compiled.report.rules,
                });
            }
            if params
                .get("report")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                value["report"] = serde_json::to_value(compiled.report)?;
            }
        }
    }
    Ok(value)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_summary(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    workspace::network_summary(&config.state_dir, sandbox, workspace)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_log(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let verdict = match params.get("verdict").and_then(Value::as_str) {
        None => None,
        Some("allow") => Some(enclave_netd::record::RecordVerdict::Allow),
        Some("deny") => Some(enclave_netd::record::RecordVerdict::Deny),
        Some("would_deny") => Some(enclave_netd::record::RecordVerdict::WouldDeny),
        Some(other) => {
            anyhow::bail!("verdict must be allow, deny, or would_deny, found '{other}'");
        }
    };
    let since_seq = params.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
    let since = params
        .get("since")
        .and_then(Value::as_str)
        .filter(|since| since.parse::<u64>().is_err());
    let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let name = params.get("name").and_then(Value::as_str);
    workspace::network_log(
        &config.state_dir,
        sandbox,
        workspace,
        &workspace::LogFilter {
            verdict,
            name,
            since,
            since_seq,
            limit,
        },
    )
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_monitor(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let on = params
        .get("on")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("missing boolean 'on'"))?;
    workspace::set_network_monitor(&config.state_dir, sandbox, workspace, on)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_set(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    if let Some(doc) = params.get("policy") {
        let bundle: enclave_netpolicy::compiler::RawPolicyBundle =
            serde_json::from_value(doc.clone())
                .map_err(|error| anyhow::anyhow!("invalid 'policy' document: {error}"))?;
        let preset = params
            .get("preset_ref")
            .map(|reference| {
                serde_json::from_value(reference.clone())
                    .map_err(|error| anyhow::anyhow!("invalid 'preset_ref': {error}"))
            })
            .transpose()?;
        return workspace::set_netpolicy_doc(&config.state_dir, sandbox, workspace, bundle, preset);
    }
    if let Some(name) = params.get("preset").and_then(Value::as_str) {
        let (bundle, preset) = crate::network::policy_doc::resolve_preset(name)?;
        return workspace::set_netpolicy_doc(
            &config.state_dir,
            sandbox,
            workspace,
            bundle,
            Some(preset),
        );
    }
    let policy = if let Some(preset) = params.get("network_preset").and_then(Value::as_str) {
        crate::network::policy::WorkspaceNetworkPolicy::from_preset(preset)?
    } else {
        serde_json::from_value(
            params
                .get("network")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'network' policy"))?,
        )
        .map_err(|error| anyhow::anyhow!("invalid 'network' policy: {error}"))?
    };
    workspace::set_workspace_network_policy(&config.state_dir, sandbox, workspace, &policy)?;
    Ok(serde_json::to_value(policy)?)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_rules_add(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let rule: enclave_netpolicy::rule::RawRule = serde_json::from_value(
        params
            .get("rule")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing 'rule'"))?,
    )
    .map_err(|error| anyhow::anyhow!("invalid 'rule': {error}"))?;
    workspace::add_netpolicy_rule(&config.state_dir, sandbox, workspace, rule)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_rule_remove(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let id = require_param_str(params, &["rule_id", "id"])?;
    workspace::remove_netpolicy_rule(&config.state_dir, sandbox, workspace, id)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_mode(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let mode = match params.get("mode").and_then(Value::as_str) {
        Some("enforce") => enclave_netpolicy::policy::Mode::Enforce,
        Some("monitor") => enclave_netpolicy::policy::Mode::Monitor,
        Some("learn") => enclave_netpolicy::policy::Mode::Learn,
        Some(other) => anyhow::bail!("mode must be enforce, monitor, or learn, found '{other}'"),
        None => anyhow::bail!("missing 'mode'"),
    };
    workspace::set_netpolicy_mode(&config.state_dir, sandbox, workspace, mode)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_validate(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let bundle: enclave_netpolicy::compiler::RawPolicyBundle = serde_json::from_value(
        params
            .get("policy")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing 'policy'"))?,
    )
    .map_err(|error| anyhow::anyhow!("invalid 'policy': {error}"))?;
    workspace::validate_netpolicy_candidate(&config.state_dir, sandbox, workspace, bundle)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_explain(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let target = require_param_str(params, &["target"])?;
    let method = params.get("method").and_then(Value::as_str);
    let port = params
        .get("port")
        .map(|port| {
            port.as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| anyhow::anyhow!("explain 'port' must be an integer 0-65535"))
        })
        .transpose()?;
    let ip = params
        .get("ip")
        .map(|ip| {
            ip.as_str()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                .ok_or_else(|| anyhow::anyhow!("explain 'ip' must be an IP literal"))
        })
        .transpose()?;
    let tier = params.get("tier").and_then(Value::as_str);
    workspace::explain_netpolicy_request(
        &config.state_dir,
        sandbox,
        workspace,
        &workspace::ExplainRequest {
            target,
            method,
            port,
            ip,
            tier,
        },
    )
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_profile_save(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let name = require_param_str(params, &["profile", "name"])?;
    // Without a bundle the live document is snapshotted; a workspace
    // with no document has nothing to save.
    let bundle: enclave_netpolicy::compiler::RawPolicyBundle = match params.get("policy") {
        Some(doc) => serde_json::from_value(doc.clone())
            .map_err(|error| anyhow::anyhow!("invalid 'policy': {error}"))?,
        None => {
            let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace)?;
            crate::network::policy_doc::read_doc(std::path::Path::new(&metadata.workspace_path))?
                .map(|doc| doc.bundle)
                .ok_or_else(|| anyhow::anyhow!("no live policy document to save"))?
        }
    };
    workspace::save_netpolicy_profile(&config.state_dir, sandbox, workspace, name, bundle)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_network_profile_use(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let name = require_param_str(params, &["profile", "name"])?;
    workspace::use_netpolicy_profile(&config.state_dir, sandbox, workspace, name)
}
