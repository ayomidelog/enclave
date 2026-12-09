use super::*;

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
