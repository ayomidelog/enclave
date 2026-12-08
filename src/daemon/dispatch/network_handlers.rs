use super::*;

pub(super) fn dispatch_network_feeds_set(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let list = require_param_str(params, &["list", "name"])?;
    let feed: crate::network::lists::FeedConfig = serde_json::from_value(
        params
            .get("feed")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing 'feed'"))?,
    )
    .map_err(|error| anyhow::anyhow!("invalid 'feed': {error}"))?;
    if crate::network::lists::is_builtin(list) {
        anyhow::bail!("'{list}' is a built-in list and cannot take a feed");
    }
    crate::network::feeds::validate_feed_config(&feed)
        .map_err(|error| anyhow::anyhow!("invalid 'feed': {error:#}"))?;
    crate::network::lists::set_feed(&config.state_dir, list, feed)?;
    crate::operation::set_audit_details(serde_json::json!({ "list": list }));
    Ok(serde_json::json!({ "list": list }))
}

pub(super) fn dispatch_network_lists_rollback(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let list = require_param_str(params, &["list", "name"])?;
    let version = require_param_str(params, &["version"])?;
    if crate::network::lists::is_builtin(list) {
        anyhow::bail!("'{list}' is a built-in list and cannot roll back");
    }
    let manifest = crate::network::lists::read_manifest(&config.state_dir, list)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{list}'"))?;
    if !manifest.versions.contains_key(version) {
        anyhow::bail!("list '{list}' has no version '{version}'");
    }
    // Roll back the feed channel when the list has one; otherwise the
    // caller names the channel to move.
    let channel = params
        .get("channel")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| manifest.feed.as_ref().map(|feed| feed.channel.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("list '{list}' has no feed channel; name 'channel' explicitly")
        })?;
    let before = manifest.channels.get(&channel).cloned().unwrap_or_default();
    crate::network::lists::set_channel(&config.state_dir, list, &channel, version)?;
    crate::network::netd::reapply_list_consumers(&config.state_dir, list, &channel);
    crate::operation::set_audit_details(serde_json::json!({
        "list": list,
        "channel": channel,
        "version_before": before,
        "version_after": version,
    }));
    Ok(serde_json::json!({
        "list": list,
        "channel": channel,
        "version": version,
    }))
}

pub(super) fn dispatch_network_block(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    crate::network::layers::require_system_approval(&config.state_dir, params)?;
    let target = require_param_str(params, &["target", "domain"])?;
    let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
    let rule = block_rule(target)?;
    let mut layer = crate::network::layers::read_system(&config.state_dir)?
        .map(|doc| doc.layer)
        .unwrap_or_default();
    // Idempotent: the same target twice keeps one rule (re-saved under
    // a fresh id would pile up duplicates across incidents).
    layer.rules.retain(|existing| {
        existing.action != enclave_netpolicy::rule::Action::Deny
            || (existing.domains != rule.domains || existing.cidrs != rule.cidrs)
    });
    layer.rules.push(rule.clone());
    let stored = crate::network::layers::store_system(&config.state_dir, layer)?;
    let workspaces = workspace::reapply_all_documented_count(&config.state_dir);
    crate::operation::set_audit_details(serde_json::json!({
        "target": target,
        "reason": reason,
        "rule": rule.id,
        "generation": stored.generation,
        "workspaces": workspaces,
    }));
    Ok(serde_json::json!({
        "target": target,
        "rule": rule.id,
        "generation": stored.generation,
        "workspaces": workspaces,
    }))
}

/// One emergency deny rule for `target`: an IP literal or CIDR becomes
/// a CIDR rule, anything else a domain rule. Garbage refuses rather
/// than installing a rule that matches nothing.
fn block_rule(target: &str) -> Result<enclave_netpolicy::rule::RawRule> {
    use enclave_netpolicy::rule::{Action, RawRule};
    let target = target.trim().trim_end_matches('.');
    if target.is_empty() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            "block target must not be empty",
        ));
    }
    let (domains, cidrs) = if target.contains('/') || target.parse::<std::net::IpAddr>().is_ok() {
        enclave_netpolicy::cidr::CidrRule::parse(target).map_err(|_| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("'{target}' is not a valid CIDR or IP literal"),
            )
        })?;
        (Vec::new(), vec![target.to_string()])
    } else {
        enclave_netpolicy::pattern::DomainPattern::parse(target).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("'{target}' is not a valid domain: {error}"),
            )
        })?;
        (vec![target.to_string()], Vec::new())
    };
    Ok(RawRule {
        id: Some(format!("block-{id}", id = slug(target))),
        action: Action::Deny,
        domains,
        urls: Vec::new(),
        cidrs,
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: Some("emergency block".to_string()),
        expires_at: None,
        labels: Default::default(),
    })
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/dispatch_network.rs"]
mod tests;

pub(super) fn dispatch_network_ca_init(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let project = params
        .get("project")
        .and_then(Value::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project)
        .map_err(|error| anyhow::anyhow!("invalid 'project': {error:#}"))?;
    let ca_dir = crate::project::project_root(&config.state_dir, project);
    let created = !enclave_ca::ca_cert_path(&ca_dir).is_file();
    enclave_ca::ensure_ca(&ca_dir).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkCaUnavailable,
            format!("CA for project '{project}' unusable: {error:#}"),
        )
    })?;
    crate::operation::set_audit_details(serde_json::json!({
        "project": project,
        "created": created,
    }));
    Ok(serde_json::json!({ "project": project, "created": created }))
}

pub(super) fn dispatch_network_ca_rotate(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let project = params
        .get("project")
        .and_then(Value::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    // Same validation as ca_init: an unvalidated project here reached
    // project_root with `../` segments intact.
    crate::project::validate_shared_project_name(project)
        .map_err(|error| anyhow::anyhow!("invalid 'project': {error:#}"))?;
    let ca_dir = crate::project::project_root(&config.state_dir, project);
    if !enclave_ca::ca_cert_path(&ca_dir).is_file() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkCaUnavailable,
            format!("no CA provisioned for project '{project}'; init first"),
        ));
    }
    let hosts = crate::network::netd::project_url_hosts(project);
    enclave_ca::rotate_ca(&ca_dir, &hosts).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkCaUnavailable,
            format!("rotation for project '{project}' failed: {error:#}"),
        )
    })?;
    let reinjected = crate::network::ca::reinject_project(&config.state_dir, project);
    if let Some(broker) = crate::network::event_broker() {
        broker.publish(
            enclave_protocol::EventType::NetworkCaRotated,
            None,
            None,
            None,
            serde_json::json!({ "project": project, "workspaces": reinjected }),
        );
    }
    crate::operation::set_audit_details(serde_json::json!({
        "project": project,
        "workspaces": reinjected,
    }));
    Ok(serde_json::json!({ "project": project, "rotated": true, "workspaces": reinjected }))
}

pub(super) fn dispatch_network_ca_attach(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let rootfs = live_rootfs(&config.state_dir, sandbox, workspace);
    let (_, attachment) =
        crate::network::ca::attach(&config.state_dir, sandbox, workspace, rootfs.as_deref())?;
    crate::operation::set_audit_details(serde_json::json!({
        "workspace": workspace,
        "project": attachment.project,
    }));
    Ok(serde_json::json!({
        "workspace": workspace,
        "project": attachment.project,
        "attached_at": attachment.attached_at,
    }))
}

pub(super) fn dispatch_network_ca_detach(params: &Value, config: &DaemonConfig) -> Result<Value> {
    crate::operation::check_cancelled()?;
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let rootfs = live_rootfs(&config.state_dir, sandbox, workspace);
    let detached =
        crate::network::ca::detach(&config.state_dir, sandbox, workspace, rootfs.as_deref())?;
    crate::operation::set_audit_details(serde_json::json!({ "workspace": workspace }));
    Ok(serde_json::json!({ "workspace": workspace, "detached": detached.is_some() }))
}

/// The live rootfs for injection/removal, or `None` when the
/// workspace is stopped or its runtime is gone.
fn live_rootfs(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
) -> Option<std::path::PathBuf> {
    let metadata = workspace::workspace_metadata(state_dir, sandbox, workspace).ok()?;
    if !metadata.status.is_running() {
        return None;
    }
    let pid = metadata.runtime_pid?;
    let root = std::path::PathBuf::from(format!("/proc/{pid}/root"));
    root.is_dir().then_some(root)
}

/// A rule id from a block target: lowercase alphanumerics and dashes.
fn slug(target: &str) -> String {
    let mut slug = String::new();
    for byte in target.bytes() {
        if byte.is_ascii_alphanumeric() {
            slug.push(byte.to_ascii_lowercase() as char);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug.truncate(48);
    slug
}
