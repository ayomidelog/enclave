use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Instant;

use anyhow::{Context, Result};

mod archive;
pub(crate) mod auth;
pub mod bootstrap;
mod cgroup;
pub(crate) mod config;
mod download;
mod install;
mod keys;
mod landlock;
pub(crate) mod lifecycle;
mod logs;
mod manifest;
mod process;
mod sandbox;
mod signature;
pub(crate) mod sink;
mod staging;
mod state;
pub(crate) mod storage;
mod supervisor;

pub use manifest::{
    PluginCommandView, PluginFailurePolicy, PluginManifest, PluginMode, PluginPermissions,
    PluginView,
};
pub use signature::{artifact_digest, artifact_digest_hex};

use manifest::load_manifest;
use signature::TrustStore;

pub use install::{install, install_source};
pub use keys::{list as list_keys, remove as remove_key, TrustKey};

const PLUGIN_CALL_METHOD: &str = "hook.pre_workspace_start";
pub(super) static CATALOG_LOCK: RwLock<()> = RwLock::new(());

pub fn plugins_root(state_dir: &Path) -> PathBuf {
    state_dir.join("plugins")
}

pub fn list(state_dir: &Path) -> Result<Vec<PluginView>> {
    load_plugins(state_dir).map_err(|error| {
        if crate::error::code_of(&error) == crate::error::ErrorCode::PluginUnavailable {
            error
        } else {
            crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                format!("plugin discovery failed: {error:#}"),
            )
        }
    })
}

fn load_plugins(state_dir: &Path) -> Result<Vec<PluginView>> {
    let _catalog = CATALOG_LOCK
        .read()
        .unwrap_or_else(|error| error.into_inner());
    let trust = TrustStore::load(state_dir)?;
    let mut plugins = BTreeMap::new();
    for root in roots(state_dir) {
        for mut plugin in load_root(&root, trust.as_ref())? {
            plugin.enabled = state::effective_enabled(state_dir, &plugin.name, plugin.enabled)?;
            plugins.insert(plugin.name.clone(), plugin);
        }
    }
    Ok(plugins.into_values().collect())
}

pub fn set_enabled(state_dir: &Path, name: &str, enabled: bool) -> Result<PluginView> {
    let plugin = permissions(state_dir, name)?;
    state::set_enabled(state_dir, name, enabled)?;
    auth::clear_cache();
    sink::invalidate();
    let _ = logs::append(
        state_dir,
        name,
        if enabled { "enabled" } else { "disabled" },
    );
    let mut plugin = plugin;
    plugin.enabled = enabled;
    Ok(plugin)
}

pub fn permissions(state_dir: &Path, name: &str) -> Result<PluginView> {
    list(state_dir)?
        .into_iter()
        .find(|plugin| plugin.name == name)
        .ok_or_else(|| anyhow::anyhow!("plugin '{name}' was not found"))
}

pub fn tail_logs(state_dir: &Path, name: &str, limit: usize) -> Result<Vec<String>> {
    logs::tail(state_dir, name, limit)
}

pub fn record_log(state_dir: &Path, name: &str, message: &str) {
    let _ = logs::append(state_dir, name, message);
}

pub fn validate_path(path: &Path) -> Result<PluginView> {
    let manifest_path = if path.is_dir() {
        path.join("plugin.toml")
    } else {
        path.to_path_buf()
    };
    load_manifest(&manifest_path, None)
}

/// The outcome of admission: the effective start limits plus the patches
/// that produced them, for the audit trail.
pub struct Admission {
    pub limits: crate::workspace::WorkspaceLimits,
    pub patches: Vec<PolicyPatch>,
}

/// One plugin's applied patch.
pub struct PolicyPatch {
    pub plugin: String,
    pub patch: serde_json::Value,
}

pub fn authorize_workspace_start(
    state_dir: &Path,
    operation_id: Option<&str>,
    sandbox: &crate::sandbox::SandboxMetadata,
    workspace: &crate::workspace::WorkspaceMetadata,
) -> Result<Admission> {
    let mut limits = workspace.limits.clone();
    let mut patches = Vec::new();
    let plugins = list(state_dir)?;
    for plugin in plugins
        .into_iter()
        .filter(|plugin| plugin.enabled && plugin.kind == "policy")
    {
        let params = serde_json::json!({
            "operation_id": operation_id,
            "project": crate::project::current(),
            "sandbox": { "id": sandbox.id, "name": sandbox.name },
            "workspace": {
                "id": workspace.id,
                "name": workspace.name,
                "limits": limits,
            },
            "config": config::config_for(state_dir, &plugin),
        });
        let started = Instant::now();
        let decision = match invoke(state_dir, &plugin, PLUGIN_CALL_METHOD, &params) {
            Ok(decision) => decision,
            Err(error) => {
                let outcome = if crate::error::code_of(&error) == crate::error::ErrorCode::Cancelled
                {
                    "cancelled"
                } else if plugin.on_failure == PluginFailurePolicy::FailOpen {
                    "open"
                } else {
                    "error"
                };
                crate::metrics::plugin_finished(&plugin.name, outcome, started.elapsed());
                if crate::error::code_of(&error) == crate::error::ErrorCode::Cancelled
                    || plugin.on_failure == PluginFailurePolicy::FailClosed
                {
                    return Err(error);
                }
                tracing::warn!(
                    plugin = %plugin.name,
                    "plugin failed open for workspace start: {error:#}"
                );
                continue;
            }
        };
        let (allowed, message, patch) = match parse_decision(&decision) {
            Ok(decision) => decision,
            Err(error) => {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                if plugin.on_failure == PluginFailurePolicy::FailOpen {
                    tracing::warn!(
                        plugin = %plugin.name,
                        "plugin returned no usable decision; failing open"
                    );
                    continue;
                }
                return Err(error);
            }
        };
        let outcome = match allowed.as_str() {
            "allow" => "allow",
            "deny" => "deny",
            _ => "error",
        };
        crate::metrics::plugin_finished(&plugin.name, outcome, started.elapsed());
        if allowed == "deny" {
            let message = message
                .as_deref()
                .unwrap_or("workspace start denied by policy plugin");
            return Err(crate::error::coded(
                crate::error::ErrorCode::PolicyDenied,
                format!("plugin {} denied workspace start: {message}", plugin.name),
            ));
        }
        if allowed != "allow" {
            let error = crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                format!(
                    "plugin {} returned an unknown decision '{allowed}'",
                    plugin.name
                ),
            );
            if plugin.on_failure == PluginFailurePolicy::FailOpen {
                tracing::warn!(
                    plugin = %plugin.name,
                    "plugin returned an unknown decision; failing open"
                );
                continue;
            }
            return Err(error);
        }
        if let Some(patch) = patch {
            if let Err(error) = apply_limits_patch(&plugin.name, &mut limits, &patch) {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                if plugin.on_failure == PluginFailurePolicy::FailOpen {
                    tracing::warn!(
                        plugin = %plugin.name,
                        "plugin returned an unusable patch; failing open: {error:#}"
                    );
                    continue;
                }
                return Err(error);
            }
            patches.push(PolicyPatch {
                plugin: plugin.name.clone(),
                patch,
            });
        }
    }
    Ok(Admission { limits, patches })
}

/// Apply a decision patch to the start's limits.
///
/// Only `add` and `replace` onto `/limits/<field>` are accepted, for the five
/// cgroup-enforced fields with correctly typed values. `disk_bytes` is
/// rejected because growing storage needs an image resize, not a metadata
/// edit. Anything else is a plugin bug, handled under the plugin's failure
/// policy.
fn apply_limits_patch(
    plugin: &str,
    limits: &mut crate::workspace::WorkspaceLimits,
    patch: &serde_json::Value,
) -> Result<()> {
    let ops = patch.as_array().ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::PluginUnavailable,
            format!("plugin {plugin} returned a patch that is not a list"),
        )
    })?;
    for op in ops {
        let action = op.get("op").and_then(serde_json::Value::as_str);
        if !matches!(action, Some("add") | Some("replace")) {
            return Err(crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                format!("plugin {plugin} returned an unsupported patch op"),
            ));
        }
        let field = op.get("path").and_then(serde_json::Value::as_str);
        let value = op.get("value").unwrap_or(&serde_json::Value::Null);
        let patched = match field {
            Some("/limits/cpu_seconds") => {
                value.as_u64().map(|value| limits.cpu_seconds = Some(value))
            }
            Some("/limits/max_processes") => value
                .as_u64()
                .map(|value| limits.max_processes = Some(value)),
            Some("/limits/max_open_files") => value
                .as_u64()
                .map(|value| limits.max_open_files = Some(value)),
            Some("/limits/memory_bytes") => value
                .as_u64()
                .map(|value| limits.memory_bytes = Some(value)),
            Some("/limits/cpu_percent") => {
                value.as_f64().map(|value| limits.cpu_percent = Some(value))
            }
            _ => None,
        };
        if patched.is_none() {
            return Err(crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                format!("plugin {plugin} returned an unusable patch op"),
            ));
        }
    }
    Ok(())
}

pub fn shutdown() {
    sink::shutdown();
    supervisor::global().shutdown();
}

fn parse_decision(
    response: &serde_json::Value,
) -> Result<(String, Option<String>, Option<serde_json::Value>)> {
    if let Some(error) = response.get("error") {
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| error.as_str())
            .unwrap_or("plugin returned a JSON-RPC error");
        return Err(crate::error::coded(
            crate::error::ErrorCode::PluginUnavailable,
            message.to_string(),
        ));
    }
    let result = response.get("result").unwrap_or(response);
    if let Some(error) = result.get("error") {
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| error.as_str())
            .unwrap_or("plugin returned an error");
        return Err(crate::error::coded(
            crate::error::ErrorCode::PluginUnavailable,
            message.to_string(),
        ));
    }
    let decision = result
        .get("decision")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                "plugin response has no decision",
            )
        })?;
    let message = result
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let patch = result.get("patch").cloned();
    Ok((decision.to_string(), message, patch))
}

pub(crate) fn invoke(
    state_dir: &Path,
    plugin: &PluginView,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value> {
    match plugin.mode {
        PluginMode::Oneshot => process::call_oneshot(state_dir, plugin, method, params),
        PluginMode::LongLived => {
            let request = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            });
            supervisor::global().call(state_dir, plugin, &request)
        }
    }
}

fn roots(state_dir: &Path) -> Vec<PathBuf> {
    vec![
        plugins_root(state_dir),
        PathBuf::from("/etc/enclave/plugins.d"),
    ]
}

fn load_root(root: &Path, trust: Option<&TrustStore>) -> Result<Vec<PluginView>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", root.display()))
        }
    };
    let mut plugins = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read {}", root.display()))?;
        if !entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?
            .is_dir()
        {
            continue;
        }
        let manifest = entry.path().join("plugin.toml");
        if manifest.is_file() {
            plugins.push(load_manifest(&manifest, trust)?);
        }
    }
    Ok(plugins)
}

#[cfg(test)]
#[path = "../../tests/src/plugin/mod.rs"]
mod tests;
