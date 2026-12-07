use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::WorkspaceNetworkGet(sandbox, workspace) => {
            let effective = request
                .query
                .get("effective")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes"));
            let report = request
                .query
                .get("report")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes"));
            env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.get",
                    json!({ "sandbox": sandbox, "workspace": workspace, "effective": effective, "report": report }),
                )
        }
        Route::WorkspaceNetworkSet(sandbox, workspace) => {
            // A new-model document travels as `body.policy` so the legacy
            // `network` field keeps its shape; the dispatch layer branches
            // on the same key.
            if let Some(policy) = body.get("policy") {
                let mut params =
                    json!({ "sandbox": sandbox, "workspace": workspace, "policy": policy });
                if let Some(preset_ref) = body.get("preset_ref") {
                    params["preset_ref"] = preset_ref.clone();
                }
                return env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.set",
                    params,
                );
            }
            if let Some(preset) = body.get("preset") {
                return env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.set",
                    json!({ "sandbox": sandbox, "workspace": workspace, "preset": preset }),
                );
            }
            let network = body.get("network").cloned().unwrap_or_else(|| body.clone());
            let mut params =
                json!({ "sandbox": sandbox, "workspace": workspace, "network": network });
            // A preset travels beside the policy document; dropping it would
            // silently apply defaults instead of the named preset.
            if let Some(preset) = body.get("network_preset") {
                params["network_preset"] = preset.clone();
            }
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.set",
                params,
            )
        }
        Route::WorkspaceNetworkSummary(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.summary",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::WorkspaceNetworkLog(sandbox, workspace) => {
            let verdict = request.query.get("verdict").map(String::as_str);
            // `since` aliases `since_seq`: the store is seq-indexed.
            let since_seq = request
                .query
                .get("since_seq")
                .or_else(|| request.query.get("since"))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = request
                .query
                .get("limit")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(100);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.log",
                json!({
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "verdict": verdict,
                    "name": request.query.get("name"),
                    "since_seq": since_seq,
                    "limit": limit,
                }),
            )
        }
        Route::WorkspaceNetworkMonitor(sandbox, workspace) => {
            // Passed through untouched: a missing `on` must fail, never
            // silently default (especially not to off).
            let on = body.get("on").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.monitor",
                json!({ "sandbox": sandbox, "workspace": workspace, "on": on }),
            )
        }
        Route::WorkspaceNetworkRulesAdd(sandbox, workspace) => {
            let rule = body.get("rule").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.rules.add",
                json!({ "sandbox": sandbox, "workspace": workspace, "rule": rule }),
            )
        }
        Route::WorkspaceNetworkRuleRemove(sandbox, workspace, id) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.rules.remove",
            json!({ "sandbox": sandbox, "workspace": workspace, "rule_id": id }),
        ),
        Route::WorkspaceNetworkMode(sandbox, workspace) => {
            let mode = body.get("mode").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.mode",
                json!({ "sandbox": sandbox, "workspace": workspace, "mode": mode }),
            )
        }
        Route::WorkspaceNetworkValidate(sandbox, workspace) => {
            let policy = body.get("policy").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.validate",
                json!({ "sandbox": sandbox, "workspace": workspace, "policy": policy }),
            )
        }
        Route::WorkspaceNetworkExplain(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.explain",
            json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "target": body.get("target").cloned().unwrap_or(Value::Null),
                "method": body.get("method").cloned().unwrap_or(Value::Null),
                "port": body.get("port").cloned().unwrap_or(Value::Null),
                "ip": body.get("ip").cloned().unwrap_or(Value::Null),
                "tier": body.get("tier").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::WorkspaceNetworkProfileSave(sandbox, workspace, name) => {
            let policy = body.get("policy").cloned().unwrap_or(Value::Null);
            env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.profile.save",
                    json!({ "sandbox": sandbox, "workspace": workspace, "profile": name, "policy": policy }),
                )
        }
        Route::WorkspaceNetworkProfileUse(sandbox, workspace, name) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.profile.use",
            json!({ "sandbox": sandbox, "workspace": workspace, "profile": name }),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
