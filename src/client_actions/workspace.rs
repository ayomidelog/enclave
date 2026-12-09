use super::*;

pub(crate) fn route_workspace_action(action: &str, params: &Value) -> Result<(HttpCall, Adapt)> {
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
