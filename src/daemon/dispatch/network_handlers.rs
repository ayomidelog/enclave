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
