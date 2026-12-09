//! Pre/post lifecycle hooks backed by lifecycle plugins.

use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use serde_json::{json, Value};

use super::manifest::{PluginFailurePolicy, PluginView};

pub(crate) struct Target<'a> {
    pub sandbox_id: &'a str,
    pub sandbox_name: &'a str,
    pub workspace_id: &'a str,
    pub workspace_name: &'a str,
}

impl<'a> Target<'a> {
    pub(crate) fn for_workspace(
        sandbox_name: &'a str,
        workspace: &'a crate::workspace::WorkspaceMetadata,
    ) -> Self {
        Self {
            sandbox_id: &workspace.sandbox_id,
            sandbox_name,
            workspace_id: &workspace.id,
            workspace_name: &workspace.name,
        }
    }

    fn params(
        &self,
        state_dir: &Path,
        plugin: &super::PluginView,
        hook: &str,
        extra: &Value,
    ) -> Value {
        let mut params = json!({
            "operation_id": crate::operation::current(),
            "project": crate::project::current(),
            "hook": hook,
            "sandbox": { "id": self.sandbox_id, "name": self.sandbox_name },
            "workspace": { "id": self.workspace_id, "name": self.workspace_name },
            "config": super::config::config_for(state_dir, plugin),
        });
        if let (Some(params), Some(extra)) = (params.as_object_mut(), extra.as_object()) {
            params.extend(extra.clone());
        }
        params
    }
}

/// Run pre-hooks; a denial or a fail-closed plugin failure aborts the operation.
pub(crate) fn pre(state_dir: &Path, hook: &str, target: &Target<'_>, extra: Value) -> Result<()> {
    for plugin in plugins_for(state_dir, hook)? {
        let started = Instant::now();
        let method = format!("hook.{hook}");
        let decision = match super::invoke(
            state_dir,
            &plugin,
            &method,
            &target.params(state_dir, &plugin, hook, &extra),
        ) {
            Ok(decision) => decision,
            Err(error) => {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                if plugin.on_failure == PluginFailurePolicy::FailOpen {
                    tracing::warn!(
                        plugin = %plugin.name,
                        hook,
                        "lifecycle hook failed open: {error:#}"
                    );
                    continue;
                }
                return Err(error);
            }
        };
        let (allowed, message) = match parse_decision(&decision) {
            Ok(decision) => decision,
            Err(error) => {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                if plugin.on_failure == PluginFailurePolicy::FailOpen {
                    tracing::warn!(
                        plugin = %plugin.name,
                        hook,
                        "lifecycle hook returned no decision; failing open"
                    );
                    continue;
                }
                return Err(error);
            }
        };
        crate::metrics::plugin_finished(&plugin.name, &allowed, started.elapsed());
        if allowed == "deny" {
            let message = message.unwrap_or_else(|| format!("{hook} denied by lifecycle plugin"));
            return Err(crate::error::coded(
                crate::error::ErrorCode::PolicyDenied,
                format!("plugin {} denied {hook}: {message}", plugin.name),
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
                continue;
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Run post-hooks; failures are logged but never fail a completed operation.
pub(crate) fn post(state_dir: &Path, hook: &str, target: &Target<'_>, extra: Value) {
    let plugins = match plugins_for(state_dir, hook) {
        Ok(plugins) => plugins,
        Err(error) => {
            tracing::warn!("failed to discover lifecycle plugins: {error:#}");
            return;
        }
    };
    for plugin in plugins {
        let started = Instant::now();
        let method = format!("hook.{hook}");
        match super::invoke(
            state_dir,
            &plugin,
            &method,
            &target.params(state_dir, &plugin, hook, &extra),
        ) {
            Ok(_) => crate::metrics::plugin_finished(&plugin.name, "post", started.elapsed()),
            Err(error) => {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                let _ = super::logs::append(
                    state_dir,
                    &plugin.name,
                    &format!("{hook} failed: {error:#}"),
                );
            }
        }
    }
}

fn plugins_for(state_dir: &Path, hook: &str) -> Result<Vec<PluginView>> {
    Ok(super::list(state_dir)?
        .into_iter()
        .filter(|plugin| {
            plugin.enabled
                && plugin.kind == "lifecycle"
                && plugin.hooks.iter().any(|candidate| candidate == hook)
        })
        .collect())
}

fn parse_decision(response: &Value) -> Result<(String, Option<String>)> {
    if let Some(error) = response.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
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
            .and_then(Value::as_str)
            .or_else(|| error.as_str())
            .unwrap_or("plugin returned an error");
        return Err(crate::error::coded(
            crate::error::ErrorCode::PluginUnavailable,
            message.to_string(),
        ));
    }
    let decision = result
        .get("decision")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                "lifecycle plugin response has no decision",
            )
        })?
        .to_string();
    let message = result
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((decision, message))
}
