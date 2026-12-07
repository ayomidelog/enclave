use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Plugins => env.call(Target::Daemon, None, None, "plugin.list", json!({})),
        Route::PluginInstall => {
            let source = body
                .get("source")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "plugin install requires 'source'",
                    )
                })?;
            env.call(
                Target::Daemon,
                None,
                None,
                "plugin.install",
                json!({ "source": source }),
            )
        }
        Route::Plugin(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.permissions",
            json!({ "name": name }),
        ),
        Route::PluginEnable(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.enable",
            json!({ "name": name }),
        ),
        Route::PluginDisable(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.disable",
            json!({ "name": name }),
        ),
        Route::PluginLogs(name) => {
            let tail = request.query_u64("tail").unwrap_or(200);
            env.call(
                Target::Daemon,
                None,
                None,
                "plugin.logs",
                json!({ "name": name, "tail": tail }),
            )
        }
        Route::PluginConfig(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.config.get",
            json!({ "name": name }),
        ),
        Route::PluginConfigSet(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.config.set",
            json!({ "name": name, "config": body }),
        ),
        Route::PluginKeys => env.call(Target::Daemon, None, None, "plugin.key.list", json!({})),
        Route::PluginKey(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.key.remove",
            json!({ "name": name }),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
