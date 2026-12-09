use super::*;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::Templates => {
            let scope = request.query.get("scope").map(String::as_str);
            env.call(
                Target::Daemon,
                None,
                None,
                "template.list",
                json!({ "scope": scope }),
            )
        }
        Route::Template(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.get",
            json!({
                "name": name,
                "version": version,
                "scope": request.query.get("scope").map(String::as_str),
            }),
        ),
        Route::BuildTemplate => {
            let params = body_object(body);
            env.call(
                Target::Daemon,
                None,
                None,
                "template.build",
                Value::Object(params),
            )
        }
        Route::BuildTemplateFile => {
            let template = body
                .get("template")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "template build requires 'template' text",
                    )
                })?;
            let sandbox = body.get("sandbox").and_then(Value::as_str).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    "template build requires 'sandbox'",
                )
            })?;
            env.call(
                Target::Daemon,
                None,
                None,
                "template.build_file",
                json!({
                    "sandbox": sandbox,
                    "template": template,
                    "params": body.get("params").cloned().unwrap_or(Value::Null),
                    "scope": body.get("scope"),
                }),
            )
        }
        Route::InstantiateTemplate(name, version) => env.call(
            Target::Workspace,
            body.get("sandbox").and_then(Value::as_str),
            body.get("workspace").and_then(Value::as_str),
            "template.instantiate",
            json!({
                "sandbox": body.get("sandbox"),
                "name": name,
                "version": version,
                "workspace": body.get("workspace"),
                "scope": body.get("scope"),
            }),
        ),
        Route::RemoveTemplate(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.remove",
            json!({
                "name": name,
                "version": version,
                "scope": request.query.get("scope").map(String::as_str),
            }),
        ),
        Route::TemplateExport(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.export",
            with_identity(body, "name", name, &[("version", version)]),
        ),
        Route::TemplateImport => {
            env.call(Target::Daemon, None, None, "template.import", body.clone())
        }
        Route::TemplateFetch => {
            env.call(Target::Daemon, None, None, "template.fetch", body.clone())
        }
        Route::SandboxTemplateList => env.call(
            Target::Sandbox,
            None,
            None,
            "sandbox.template.list",
            json!({}),
        ),
        Route::SandboxTemplateBuild => env.call(
            Target::Sandbox,
            body.get("sandbox").and_then(Value::as_str),
            None,
            "sandbox.template.build",
            body.clone(),
        ),
        Route::SandboxTemplateRemove(name) => env.call(
            Target::Sandbox,
            None,
            None,
            "sandbox.template.remove",
            json!({ "name": name }),
        ),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            "route reached the wrong handler",
        )),
    }
}
