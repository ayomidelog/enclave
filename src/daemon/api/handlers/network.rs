use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::NetworkValidate => super::super::network::validate(&env.config.state_dir, body),
        Route::NetworkListCreate => super::super::network::list_create(&env.config.state_dir, body),
        Route::NetworkListRefresh => {
            super::super::network::list_refresh(&env.config.state_dir, body)
        }
        Route::NetworkListCatalog => super::super::network::list_catalog(&env.config.state_dir),
        Route::NetworkListShow(name) => {
            super::super::network::list_show(&env.config.state_dir, name)
        }
        Route::NetworkListVersion(name) => {
            super::super::network::list_version(&env.config.state_dir, name, body)
        }
        Route::NetworkListEntries(name) => {
            super::super::network::list_entries(&env.config.state_dir, name, body)
        }
        Route::NetworkListChannel(name) => {
            super::super::network::list_channel(&env.config.state_dir, name, body)
        }
        Route::NetworkListDelete(name) => {
            super::super::network::list_delete(&env.config.state_dir, name)
        }
        Route::NetworkListDeleteVersion(name, version) => {
            super::super::network::list_delete_version(&env.config.state_dir, name, version)
        }
        Route::NetworkListDiff(name) => {
            super::super::network::list_diff(&env.config.state_dir, name, &request.query)
        }
        Route::NetworkListRollback(name) => env.call(
            Target::Daemon,
            None,
            None,
            "network.lists.rollback",
            json!({
                "list": name,
                "version": body.get("version").cloned().unwrap_or(Value::Null),
                "channel": body.get("channel").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkFeedCatalog => super::super::network::feed_catalog(&env.config.state_dir),
        Route::NetworkFeedSet => env.call(
            Target::Daemon,
            None,
            None,
            "network.feeds.set",
            json!({
                "list": body.get("list").cloned().unwrap_or(Value::Null),
                "feed": body.get("feed").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkPresetCatalog => Ok(super::super::network::preset_catalog()),
        Route::NetworkPresetShow(name) => super::super::network::preset_show(name),
        Route::NetworkBlock => env.call(
            Target::Daemon,
            None,
            None,
            "network.block",
            json!({
                "target": body.get("target").cloned().unwrap_or(Value::Null),
                "reason": body.get("reason").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkCaShow => {
            super::super::network::ca_show(&env.config.state_dir, &request.query)
        }
        Route::NetworkCaStatus => {
            super::super::network::ca_status(&env.config.state_dir, &request.query)
        }
        Route::NetworkCaInit => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.init",
            json!({ "project": body.get("project").cloned().unwrap_or(Value::Null) }),
        ),
        Route::NetworkCaRotate => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.rotate",
            json!({ "project": body.get("project").cloned().unwrap_or(Value::Null) }),
        ),
        Route::NetworkCaAttach => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.attach",
            json!({
                "sandbox": body.get("sandbox").cloned().unwrap_or(Value::Null),
                "workspace": body.get("workspace").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkCaDetach => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.detach",
            json!({
                "sandbox": body.get("sandbox").cloned().unwrap_or(Value::Null),
                "workspace": body.get("workspace").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkStats => super::super::network::stats(),
        Route::NetworkSystemLayerShow => {
            super::super::network::system_layer_show(&env.config.state_dir)
        }
        Route::NetworkSystemLayerSet => {
            super::super::network::system_layer_set(&env.config.state_dir, body)
        }
        Route::NetworkSystemLayerClear => {
            super::super::network::system_layer_clear(&env.config.state_dir, body)
        }
        Route::NetworkProjectLayerShow => {
            super::super::network::project_layer_show(&env.config.state_dir, &request.query)
        }
        Route::NetworkProjectLayerSet => {
            super::super::network::project_layer_set(&env.config.state_dir, body, &request.query)
        }
        Route::NetworkProjectLayerClear => {
            super::super::network::project_layer_clear(&env.config.state_dir, &request.query)
        }
        Route::NetworkExplain => super::super::network::explain(body),
        Route::NetworkLog => super::super::network::log(&env.config.state_dir, &request.query),
        Route::NetworkLearnShow => {
            super::super::network::learn_show(&env.config.state_dir, &request.query)
        }
        Route::NetworkLearnGenerate => {
            super::super::network::learn_generate(&env.config.state_dir, &request.query)
        }
        Route::NetworkProfileCatalog => {
            super::super::network::profile_catalog(&env.config.state_dir)
        }
        Route::NetworkProfileShow(name) => {
            super::super::network::profile_show(&env.config.state_dir, name)
        }
        Route::NetworkProfileWrite(name) => {
            super::super::network::profile_write(&env.config.state_dir, name, body)
        }
        Route::NetworkProfileDelete(name) => {
            super::super::network::profile_delete(&env.config.state_dir, name)
        }
        Route::NetworkSummary => {
            super::super::network::summary(&env.config.state_dir, &request.query)
        }
        Route::NetworkReport => {
            super::super::network::report(&env.config.state_dir, &request.query)
        }
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
