use super::*;

pub(super) fn sandbox_action(
    route: &Route,
    sandbox: &str,
    action: SandboxAction,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let action_name = match action {
        SandboxAction::Start => "sandbox.start",
        SandboxAction::Stop => "sandbox.stop",
        SandboxAction::Pause => "sandbox.pause",
        SandboxAction::Resume => "sandbox.resume",
        SandboxAction::Resize => "sandbox.resize",
        SandboxAction::Update => "sandbox.update",
        SandboxAction::Remove => "sandbox.remove",
        SandboxAction::ExecSetup => "sandbox.exec_setup",
    };
    env.call(
        route.target(),
        Some(sandbox),
        None,
        action_name,
        with_identity(body, "sandbox", sandbox, &[]),
    )
}

pub(super) fn workspace_action(
    sandbox: &str,
    workspace: &str,
    action: WorkspaceAction,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let identity = [("workspace", workspace)];
    let params = |body: &Value| with_identity(body, "sandbox", sandbox, &identity);
    match action {
        WorkspaceAction::Start => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.start",
            params(body),
        ),
        WorkspaceAction::Stop => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.stop",
            params(body),
        ),
        WorkspaceAction::Pause => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.pause",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        WorkspaceAction::Resume => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resume",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        WorkspaceAction::Resize => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resize",
            params(body),
        ),
        WorkspaceAction::Clone => {
            let names = if let Some(names) = body.get("names").and_then(Value::as_array) {
                if names.is_empty() {
                    return Err(ApiError::new(
                        ErrorCode::InvalidArgument,
                        "clone 'names' must not be empty",
                    ));
                }
                if names.len() > 64 {
                    return Err(ApiError::new(
                        ErrorCode::InvalidArgument,
                        "clone 'names' accepts at most 64 entries",
                    ));
                }
                names
                    .iter()
                    .map(|name| {
                        name.as_str().map(str::to_string).ok_or_else(|| {
                            ApiError::new(
                                ErrorCode::InvalidArgument,
                                "clone 'names' must be strings",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let name = body
                    .get("as")
                    .or_else(|| body.get("name"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ApiError::new(ErrorCode::InvalidArgument, "missing 'as' clone name")
                    })?;
                let count = body
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(1)
                    .clamp(1, 64);
                if count == 1 {
                    vec![name.to_string()]
                } else {
                    (1..=count)
                        .map(|index| format!("{name}-{index}"))
                        .collect::<Vec<_>>()
                }
            };
            let cloned = env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.clone",
                json!({
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "names": names,
                    "from_snapshot": body.get("from_snapshot").cloned(),
                    "quiesce": body.get("quiesce").cloned(),
                    "keep_partial": body.get("keep_partial").cloned(),
                    "limits": body.get("limits").cloned(),
                }),
            )?;
            Ok(json!({ "cloned": cloned }))
        }
        WorkspaceAction::Update | WorkspaceAction::Keep => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.update",
            params(body),
        ),
        WorkspaceAction::Exec => {
            let mut params = params(body);
            if let Some(argv) = body.get("argv") {
                params["command"] = argv.clone();
            } else if let Some(command) = body.get("command").and_then(Value::as_str) {
                params["command"] = json!(["/bin/sh", "-lc", command]);
            }
            let cwd = body
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or("/home")
                .to_string();
            let strict_cwd = body
                .get("strict_cwd")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if strict_cwd {
                check_exec_cwd(&env.config.state_dir, sandbox, workspace, &cwd)?;
            }
            params["cwd"] = Value::String(cwd.clone());
            let started = Instant::now();
            let result = env.call(
                Target::Exec,
                Some(sandbox),
                Some(workspace),
                "workspace.exec",
                params,
            )?;
            exec_result(
                result,
                &cwd,
                started,
                body.get("max_output_bytes").and_then(Value::as_u64),
            )
        }
        WorkspaceAction::Cp => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.cp",
            params(body),
        ),
        WorkspaceAction::Status => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            params(body),
        ),
        WorkspaceAction::Stats => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.stats",
            params(body),
        ),
        WorkspaceAction::Wait => wait_workspace(sandbox, workspace, request, env),
        WorkspaceAction::PortsList => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.list",
            params(body),
        ),
        WorkspaceAction::PortPublish => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.publish",
            params(body),
        ),
        WorkspaceAction::PortUnpublish => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.unpublish",
            params(body),
        ),
        WorkspaceAction::Logs => {
            let mut params = params(body);
            for name in ["tail", "offset", "stream_id"] {
                if let Some(value) = request.query.get(name) {
                    params[name] = Value::String(value.clone());
                }
                if let Some(value) = body.get(name) {
                    params[name] = value.clone();
                }
            }
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.logs",
                params,
            )
        }
        WorkspaceAction::Snapshots => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.list",
            params(body),
        ),
        WorkspaceAction::SnapshotCreate => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot",
            params(body),
        ),
        WorkspaceAction::SnapshotRestore => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.restore",
            params(body),
        ),
        WorkspaceAction::SnapshotDelete(snapshot) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.delete",
            json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "snapshot": snapshot,
            }),
        ),
        WorkspaceAction::SnapshotGc => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.gc",
            params(body),
        ),
        WorkspaceAction::SnapshotExport(snapshot) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.export",
            with_identity(
                body,
                "sandbox",
                sandbox,
                &[("workspace", workspace), ("snapshot", snapshot.as_str())],
            ),
        ),
        WorkspaceAction::SnapshotImport => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.import",
            params(body),
        ),
        WorkspaceAction::Remove => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.remove",
            params(body),
        ),
        WorkspaceAction::CommandBegin => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.command.begin",
            params(body),
        ),
        WorkspaceAction::CommandEnd => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.command.end",
            params(body),
        ),
        WorkspaceAction::ExecCancel => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.exec.cancel",
            params(body),
        ),
        WorkspaceAction::Files => super::super::files::write_file(request, sandbox, workspace, env),
        WorkspaceAction::Ls => super::super::files::list(request, sandbox, workspace, env),
        WorkspaceAction::FileStat => {
            super::super::files::stat_file(request, sandbox, workspace, env)
        }
        WorkspaceAction::FileMkdir => {
            super::super::files::mkdir(request, sandbox, workspace, env)
        }
        WorkspaceAction::FileRemove => {
            super::super::files::remove_file(request, sandbox, workspace, env)
        }
        WorkspaceAction::FileRename => {
            super::super::files::rename_file(request, body, sandbox, workspace, env)
        }
        WorkspaceAction::FileCopy => {
            super::super::files::copy_file(request, body, sandbox, workspace, env)
        }
        WorkspaceAction::FileChecksum => {
            super::super::files::checksum(request, sandbox, workspace, env)
        }
    }
}
