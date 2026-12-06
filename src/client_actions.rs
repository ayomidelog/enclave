//! The CLI's action vocabulary spoken over the v1 HTTP API.
//!
//! Every command sends a named action with JSON params; this module is the one
//! place that turns an action into an HTTP request and the envelope data back
//! into the shape the command expects. Most actions pass their params through
//! untouched and take the data as-is, because the HTTP handlers call the same
//! dispatch the old transport did. The exceptions are marked inline:
//!
//! - identity moves into the URL path (kept in the body too, which dispatch
//!   ignores);
//! - list filters the HTTP layer expresses as query strings;
//! - responses the HTTP layer wraps or re-encodes (clone, exec, ping) are
//!   converted back so commands observe exactly what they did before.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

/// An HTTP request for one action call.
pub(crate) struct HttpCall {
    pub method: enclave_protocol::http::Method,
    pub path: String,
    pub body: Option<Value>,
}

/// How the envelope data becomes the action result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Adapt {
    /// The data already is the result.
    Identity,
    /// `{"status": "pong"}` on any success; liveness is the answer.
    Ping,
    /// Unwrap the single-key envelope object the handler adds.
    Unwrap(&'static str),
    /// Rebuild the exec result struct from the base64 HTTP shape, or the
    /// background `{job_id, status, pid}` report when the call was background.
    Exec,
    /// Keep only the named job from a job list.
    JobFilter,
}

pub(crate) fn route_action(action: &str, params: &Value) -> Result<(HttpCall, Adapt)> {
    let call = match action {
        // Daemon scope.
        "ping" => get("/v1/daemon", None),
        "daemon.health" => get("/v1/daemon/health", None),
        "daemon.doctor" => post("/v1/doctor", json!({})),
        "daemon.doctor.repair" => post("/v1/doctor", json!({ "repair": true })),
        "shutdown" => post("/v1/daemon/stop", json!({})),
        "audit.list" => get(
            "/v1/audit",
            query(params, &["since", "action", "actor", "operation_id"]),
        ),
        "audit.verify" => get("/v1/audit/verify", None),
        // Policy and registry.
        "policy.get" => get("/v1/policy", None),
        "policy.set_default" => put("/v1/policy/default", params.clone()),
        "policy.allow" => post("/v1/policy/allow", params.clone()),
        "policy.deny" => post("/v1/policy/deny", params.clone()),
        "policy.clear" => post("/v1/policy/clear", params.clone()),
        "registry.repair" => post("/v1/registry/repair", params.clone()),
        // Plugins.
        "plugin.list" => get("/v1/plugins", None),
        "plugin.install" => post("/v1/plugins/install", params.clone()),
        "plugin.enable" => post(
            &format!("/v1/plugins/{}/enable", segment(&required(params, "name")?)),
            json!({}),
        ),
        "plugin.disable" => post(
            &format!(
                "/v1/plugins/{}/disable",
                segment(&required(params, "name")?)
            ),
            json!({}),
        ),
        "plugin.logs" => get(
            &format!("/v1/plugins/{}/logs", segment(&required(params, "name")?)),
            query(params, &["tail"]),
        ),
        "plugin.permissions" => get(
            &format!("/v1/plugins/{}", segment(&required(params, "name")?)),
            None,
        ),
        "plugin.config.get" => get(
            &format!("/v1/plugins/{}/config", segment(&required(params, "name")?)),
            None,
        ),
        // The handler takes the whole body as the config document.
        "plugin.config.set" => put(
            &format!("/v1/plugins/{}/config", segment(&required(params, "name")?)),
            params.get("config").cloned().unwrap_or(Value::Null),
        ),
        "plugin.key.list" => get("/v1/plugins/keys", None),
        "plugin.key.remove" => delete(&format!(
            "/v1/plugins/keys/{}",
            segment(&required(params, "name")?)
        )),
        // Workspace templates.
        "template.list" => get("/v1/templates", query(params, &["scope"])),
        "template.get" => get(
            &format!(
                "/v1/templates/{}/{}",
                segment(&required(params, "name")?),
                segment(&required(params, "version")?),
            ),
            query(params, &["scope"]),
        ),
        "template.build" => post("/v1/templates", params.clone()),
        "template.build_file" => post("/v1/templates/build", params.clone()),
        "template.instantiate" => post(
            &format!(
                "/v1/templates/{}/{}/instantiate",
                segment(&required(params, "name")?),
                segment(&required(params, "version")?),
            ),
            params.clone(),
        ),
        "template.remove" => delete_with(
            &format!(
                "/v1/templates/{}/{}",
                segment(&required(params, "name")?),
                segment(&required(params, "version")?),
            ),
            query(params, &["scope"]),
        ),
        "template.export" => post(
            &format!(
                "/v1/templates/{}/{}/export",
                segment(&required(params, "name")?),
                segment(&required(params, "version")?),
            ),
            params.clone(),
        ),
        "template.import" => post("/v1/templates/import", params.clone()),
        "template.fetch" => post("/v1/templates/fetch", params.clone()),
        // Sandbox templates.
        "sandbox.template.list" => get("/v1/sandbox-templates", None),
        "sandbox.template.build" => post("/v1/sandbox-templates", params.clone()),
        "sandbox.template.remove" => delete(&format!(
            "/v1/sandbox-templates/{}",
            segment(&required(params, "name")?)
        )),
        // Sandbox scope.
        "sandbox.list" => get("/v1/sandboxes", None),
        "sandbox.create" => post("/v1/sandboxes", params.clone()),
        "sandbox.destroy" => delete_with(
            &format!("/v1/sandboxes/{}", segment(&sandbox_of(params)?)),
            None,
        )
        .with_body(params.clone()),
        "sandbox.start" => action_post(params, "start")?,
        "sandbox.stop" => action_post(params, "stop")?,
        "sandbox.pause" => action_post(params, "pause")?,
        "sandbox.resume" => action_post(params, "resume")?,
        "sandbox.resize" => action_post(params, "resize")?,
        "sandbox.update" => action_post(params, "update")?,
        "sandbox.remove" => action_post(params, "remove")?,
        "sandbox.exec_setup" => action_post(params, "exec-setup")?,
        "sandbox.status" => get(
            &format!("/v1/sandboxes/{}", segment(&sandbox_of(params)?)),
            None,
        ),
        "sandbox.wipe" => post("/v1/sandboxes/wipe", params.clone()),
        "process.list" => get("/v1/processes", None),
        _ => return route_workspace_action(action, params),
    };
    let adapt = match action {
        "ping" => Adapt::Ping,
        "workspace.clone" => Adapt::Unwrap("cloned"),
        "workspace.exec" => Adapt::Exec,
        "workspace.jobs.list" => Adapt::JobFilter,
        _ => Adapt::Identity,
    };
    Ok((call, adapt))
}

fn route_workspace_action(action: &str, params: &Value) -> Result<(HttpCall, Adapt)> {
    let base = || -> Result<String> {
        Ok(format!(
            "/v1/sandboxes/{}/workspaces/{}",
            segment(&sandbox_of(params)?),
            segment(&workspace_of(params)?),
        ))
    };
    let call = match action {
        "workspace.list" => match optional_sandbox(params) {
            Some(sandbox) => get(
                &format!("/v1/sandboxes/{}/workspaces", segment(&sandbox)),
                None,
            ),
            // No sandbox selects every workspace on the host.
            None => get("/v1/workspaces", None),
        },
        "workspace.create" => post(
            &format!("/v1/sandboxes/{}/workspaces", segment(&sandbox_of(params)?)),
            params.clone(),
        ),
        "workspace.destroy" => delete_with(&base()?, None).with_body(params.clone()),
        "workspace.start" => post(&format!("{}/start", base()?), params.clone()),
        "workspace.stop" => post(&format!("{}/stop", base()?), params.clone()),
        "workspace.pause" => post(&format!("{}/pause", base()?), params.clone()),
        "workspace.resume" => post(&format!("{}/resume", base()?), params.clone()),
        "workspace.resize" => post(&format!("{}/resize", base()?), params.clone()),
        "workspace.update" | "workspace.update_auth" => {
            post(&format!("{}/update", base()?), params.clone())
        }
        "workspace.remove" => post(&format!("{}/remove", base()?), params.clone()),
        "workspace.clone" => post(&format!("{}/clone", base()?), params.clone()),
        "workspace.cp" => post(&format!("{}/cp", base()?), params.clone()),
        "workspace.exec" => post(&format!("{}/exec", base()?), params.clone()),
        "workspace.exec.cancel" => post(&format!("{}/exec/cancel", base()?), params.clone()),
        "workspace.jobs.list" => get(&format!("{}/jobs", base()?), None),
        "workspace.logs" => post(&format!("{}/logs", base()?), params.clone()),
        "workspace.network.get" => get(
            &format!("{}/network", base()?),
            query(params, &["effective", "report"]),
        ),
        "workspace.network.set" => put(&format!("{}/network", base()?), params.clone()),
        "workspace.network.summary" => get(&format!("{}/network/summary", base()?), None),
        "workspace.network.log" => get(
            &format!("{}/network/log", base()?),
            query(params, &["verdict", "since_seq", "limit"]),
        ),
        "workspace.network.monitor" => {
            post(&format!("{}/network/monitor", base()?), params.clone())
        }
        "workspace.network.rules.add" => {
            post(&format!("{}/network/rules", base()?), params.clone())
        }
        "workspace.network.rules.remove" => delete(&format!(
            "{}/network/rules/{}",
            base()?,
            segment(&required(params, "rule_id")?)
        )),
        "workspace.network.mode" => post(&format!("{}/network/mode", base()?), params.clone()),
        "workspace.network.validate" => {
            post(&format!("{}/network/validate", base()?), params.clone())
        }
        "workspace.network.explain" => {
            post(&format!("{}/network/explain", base()?), params.clone())
        }
        "workspace.network.profile.save" => put(
            &format!(
                "{}/network/profile/{}",
                base()?,
                segment(&required(params, "profile")?)
            ),
            params.clone(),
        ),
        "workspace.network.profile.use" => post(
            &format!(
                "{}/network/profile/{}/use",
                base()?,
                segment(&required(params, "profile")?)
            ),
            params.clone(),
        ),
        "network.validate" => post("/v1/network/validate", params.clone()),
        "network.explain" => post("/v1/network/explain", params.clone()),
        "network.stats" => get("/v1/network/stats", None),
        "network.report" => get(
            "/v1/network/report",
            query(params, &["sandbox", "workspace", "since", "format", "top"]),
        ),
        "network.block" => post("/v1/network/block", params.clone()),
        "network.ca.show" => get("/v1/network/ca", query(params, &["project"])),
        "network.ca.init" => post("/v1/network/ca", params.clone()),
        "network.ca.rotate" => post("/v1/network/ca/rotate", params.clone()),
        "network.ca.status" => get("/v1/network/ca/status", query(params, &["project"])),
        "network.ca.attach" => post("/v1/network/ca/attach", params.clone()),
        "network.ca.detach" => post("/v1/network/ca/detach", params.clone()),
        "network.layers.system.show" => get("/v1/network/layers/system", None),
        "network.layers.system.set" => put("/v1/network/layers/system", params.clone()),
        "network.layers.system.clear" => delete("/v1/network/layers/system"),
        "network.layers.project.show" => {
            get("/v1/network/layers/project", query(params, &["project"]))
        }
        "network.layers.project.set" => HttpCall {
            method: enclave_protocol::http::Method::Put,
            path: join_query("/v1/network/layers/project", query(params, &["project"])),
            body: Some(params.clone()),
        },
        "network.layers.project.clear" => {
            delete_with("/v1/network/layers/project", query(params, &["project"]))
        }
        "network.feeds.catalog" => get("/v1/network/feeds", None),
        "network.feeds.set" => post("/v1/network/feeds", params.clone()),
        "network.presets.catalog" => get("/v1/network/presets", None),
        "network.presets.show" => get(
            &format!(
                "/v1/network/presets/{}",
                segment(&required(params, "name")?)
            ),
            None,
        ),
        "network.lists.diff" => get(
            &format!(
                "/v1/network/lists/{}/diff",
                segment(&required(params, "name")?)
            ),
            query(params, &["from", "to"]),
        ),
        "network.lists.rollback" => post(
            &format!(
                "/v1/network/lists/{}/rollback",
                segment(&required(params, "name")?)
            ),
            params.clone(),
        ),
        "project.ceiling.get" => get(
            &format!(
                "/v1/projects/{}/ceiling",
                segment(&required(params, "project")?)
            ),
            None,
        ),
        "project.ceiling.set" => put(
            &format!(
                "/v1/projects/{}/ceiling",
                segment(&required(params, "project")?)
            ),
            params.clone(),
        ),
        "network.log" => get(
            "/v1/network/log",
            query(
                params,
                &[
                    "sandbox",
                    "workspace",
                    "verdict",
                    "name",
                    "since",
                    "since_seq",
                    "limit",
                ],
            ),
        ),
        "network.summary" => get(
            "/v1/network/summary",
            query(params, &["sandbox", "workspace", "top"]),
        ),
        "network.learn.show" => get(
            "/v1/network/learn",
            query(params, &["sandbox", "workspace", "top", "limit"]),
        ),
        "network.learn.generate" => get(
            "/v1/network/learn/generate",
            query(
                params,
                &[
                    "sandbox",
                    "workspace",
                    "verdict",
                    "min_hits",
                    "top",
                    "limit",
                    "granularity",
                    "merge",
                    "exclude",
                ],
            ),
        ),
        "network.profiles.catalog" => get("/v1/network/profiles", None),
        "network.profiles.show" => get(
            &format!(
                "/v1/network/profiles/{}",
                segment(&required(params, "name")?)
            ),
            None,
        ),
        "network.profiles.write" => put(
            &format!(
                "/v1/network/profiles/{}",
                segment(&required(params, "name")?)
            ),
            params.clone(),
        ),
        "network.profiles.delete" => delete(&format!(
            "/v1/network/profiles/{}",
            segment(&required(params, "name")?)
        )),
        "network.lists.catalog" => get("/v1/network/lists", None),
        "network.lists.show" => get(
            &format!("/v1/network/lists/{}", segment(&required(params, "name")?)),
            None,
        ),
        "network.lists.create" => post("/v1/network/lists", params.clone()),
        "network.lists.refresh" => post("/v1/network/lists/refresh", params.clone()),
        "network.lists.version" => post(
            &format!(
                "/v1/network/lists/{}/versions",
                segment(&required(params, "name")?)
            ),
            params.clone(),
        ),
        "network.lists.entries" => post(
            &format!(
                "/v1/network/lists/{}/entries",
                segment(&required(params, "name")?)
            ),
            params.clone(),
        ),
        "network.lists.channel" => post(
            &format!(
                "/v1/network/lists/{}/channels",
                segment(&required(params, "name")?)
            ),
            params.clone(),
        ),
        "network.lists.delete" => delete(&format!(
            "/v1/network/lists/{}",
            segment(&required(params, "name")?)
        )),
        "network.lists.delete_version" => delete(&format!(
            "/v1/network/lists/{}/versions/{}",
            segment(&required(params, "name")?),
            segment(&required(params, "version")?)
        )),
        "workspace.port.list" => get(&format!("{}/ports", base()?), None),
        "workspace.port.publish" => post(&format!("{}/ports", base()?), params.clone()),
        "workspace.port.unpublish" => {
            delete_with(&format!("{}/ports", base()?), None).with_body(params.clone())
        }
        "workspace.runtime" => get(&format!("{}/runtime", base()?), None),
        "workspace.snapshot" => post(&format!("{}/snapshots", base()?), params.clone()),
        "workspace.snapshot.list" => get(&format!("{}/snapshots", base()?), None),
        "workspace.snapshot.delete" => delete(&format!(
            "{}/snapshots/{}",
            base()?,
            segment(&required(params, "snapshot")?)
        )),
        "workspace.snapshot.verify" => get(
            &format!(
                "{}/snapshots/{}/verify",
                base()?,
                segment(&required(params, "snapshot")?)
            ),
            None,
        ),
        "workspace.snapshot.diff" => {
            get(&format!("{}/snapshots/diff", base()?), diff_query(params)?)
        }
        "workspace.snapshot.export" => post(
            &format!(
                "{}/snapshots/{}/export",
                base()?,
                segment(&required(params, "snapshot")?)
            ),
            params.clone(),
        ),
        "workspace.snapshot.import" => {
            post(&format!("{}/snapshots/import", base()?), params.clone())
        }
        "workspace.snapshot.gc" => post(&format!("{}/snapshots/gc", base()?), params.clone()),
        "workspace.restore" => post(
            &format!(
                "{}/snapshots/{}/restore",
                base()?,
                segment(&required(params, "snapshot")?)
            ),
            params.clone(),
        ),
        "workspace.command.begin" => post(&format!("{}/command/begin", base()?), params.clone()),
        "workspace.command.end" => post(&format!("{}/command/end", base()?), params.clone()),
        "workspace.status" => get(&format!("{}/status", base()?), None),
        "workspace.stats" => get(&format!("{}/stats", base()?), None),
        "workspace.stats.list" => get("/v1/stats?detail=full", None),
        "workspace.start_many" => post("/v1/workspaces/start-many", params.clone()),
        "workspace.wipe" => post("/v1/workspaces/wipe", params.clone()),
        _ => bail!("unknown daemon action '{action}'"),
    };
    let adapt = match action {
        "workspace.clone" => Adapt::Unwrap("cloned"),
        "workspace.exec" => Adapt::Exec,
        "workspace.jobs.list" => Adapt::JobFilter,
        _ => Adapt::Identity,
    };
    Ok((call, adapt))
}

/// Convert envelope data back into the shape the action's callers expect.
pub(crate) fn adapt_response(
    action: &str,
    adapt: Adapt,
    params: &Value,
    data: Value,
) -> Result<Value> {
    match adapt {
        Adapt::Identity => Ok(data),
        Adapt::Ping => Ok(json!({ "status": "pong" })),
        Adapt::Unwrap(key) => data
            .get(key)
            .cloned()
            .with_context(|| format!("daemon response to '{action}' is missing '{key}'")),
        Adapt::Exec => adapt_exec_response(params, data),
        Adapt::JobFilter => adapt_job_filter(params, data),
    }
}

/// The HTTP exec shape carries base64 streams plus run metadata; commands
/// read the struct shape with plain strings. A background call keeps only
/// its job report.
fn adapt_exec_response(params: &Value, data: Value) -> Result<Value> {
    use base64::Engine;
    if params.get("background").and_then(Value::as_bool) == Some(true) {
        return Ok(json!({
            "job_id": data.get("job_id").cloned().unwrap_or(Value::Null),
            "status": data.get("status").cloned().unwrap_or(Value::Null),
            "pid": data.get("pid").cloned().unwrap_or(Value::Null),
        }));
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let decode = |name: &str| -> Result<String> {
        let encoded = data.get(name).and_then(Value::as_str).unwrap_or_default();
        let bytes = engine
            .decode(encoded)
            .with_context(|| format!("daemon exec response has invalid base64 '{name}'"))?;
        String::from_utf8(bytes)
            .with_context(|| format!("daemon exec response has non-UTF-8 '{name}'"))
    };
    Ok(json!({
        "exit_code": data.get("exit_code").cloned().unwrap_or(json!(0)),
        "signal": data.get("signal").cloned().unwrap_or(Value::Null),
        "stdout": decode("stdout_base64")?,
        "stderr": decode("stderr_base64")?,
        "mount_ns": data.get("mount_ns").cloned().unwrap_or(Value::Null),
        "pid_ns": data.get("pid_ns").cloned().unwrap_or(Value::Null),
        "job_id": data.get("job_id").cloned().unwrap_or(Value::Null),
        "background_job_id": data.get("background_job_id").cloned().unwrap_or(Value::Null),
    }))
}

/// The jobs endpoint lists every job; a caller that named one keeps one.
fn adapt_job_filter(params: &Value, data: Value) -> Result<Value> {
    let Some(job) = params
        .get("job")
        .and_then(Value::as_str)
        .filter(|job| !job.is_empty())
    else {
        return Ok(data);
    };
    let jobs = data.as_array().cloned().unwrap_or_default();
    Ok(Value::Array(
        jobs.into_iter()
            .filter(|entry| entry.get("id").and_then(Value::as_str) == Some(job))
            .collect(),
    ))
}

impl HttpCall {
    fn with_body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }
}

fn get(path: &str, query: Option<String>) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Get,
        path: join_query(path, query),
        body: None,
    }
}

fn post(path: &str, body: Value) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Post,
        path: path.to_string(),
        body: Some(body),
    }
}

fn put(path: &str, body: Value) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Put,
        path: path.to_string(),
        body: Some(body),
    }
}

fn delete(path: &str) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Delete,
        path: path.to_string(),
        body: None,
    }
}

fn delete_with(path: &str, query: Option<String>) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Delete,
        path: join_query(path, query),
        body: None,
    }
}

fn action_post(params: &Value, word: &str) -> Result<HttpCall> {
    Ok(post(
        &format!("/v1/sandboxes/{}/{}", segment(&sandbox_of(params)?), word),
        params.clone(),
    ))
}

fn join_query(path: &str, query: Option<String>) -> String {
    match query {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    }
}

/// The caller's sandbox under any of the legacy param names, when present.
fn optional_sandbox(params: &Value) -> Option<String> {
    params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The caller's sandbox under any of the legacy param names.
fn sandbox_of(params: &Value) -> Result<String> {
    params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("daemon action requires 'sandbox'"))
}

/// The caller's workspace under any of the legacy param names.
fn workspace_of(params: &Value) -> Result<String> {
    params
        .get("workspace")
        .or_else(|| params.get("workspace_id"))
        .or_else(|| params.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("daemon action requires 'workspace'"))
}

fn required(params: &Value, name: &str) -> Result<String> {
    params
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .with_context(|| format!("daemon action requires '{name}'"))
}

/// A query string from the params that are present and scalar.
fn query(params: &Value, names: &[&str]) -> Option<String> {
    let pairs: Vec<String> = names
        .iter()
        .filter_map(|name| {
            let value = match params.get(*name)? {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                Value::Bool(flag) => flag.to_string(),
                _ => return None,
            };
            Some(format!("{name}={}", segment(&value)))
        })
        .collect();
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("&"))
    }
}

/// Diff endpoints name their snapshots `a` and `b`; actions say from/to.
fn diff_query(params: &Value) -> Result<Option<String>> {
    let from = required(params, "from")?;
    let to = required(params, "to")?;
    Ok(Some(format!("a={}&b={}", segment(&from), segment(&to))))
}

/// Percent-encode one path segment or query value.
fn segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
#[path = "../tests/src/client_actions.rs"]
mod tests;
