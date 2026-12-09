//! Project shutdown: stop, pause, or report every target in a project.

use std::time::{Duration, Instant};

use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use super::error::Target;
use super::handlers::Env;
use super::routes::Route;

pub(super) fn shutdown(
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let mode = body.get("mode").and_then(Value::as_str).unwrap_or("stop");
    if !matches!(mode, "stop" | "down" | "pause" | "keep") {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "mode must be stop, down, pause, or keep",
        ));
    }
    let timeout = Duration::from_millis(
        body.get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(60_000)
            .clamp(1, 600_000),
    );
    let wait = body.get("wait").and_then(Value::as_bool).unwrap_or(true);
    let project = crate::project::current();

    if !wait {
        let mut queued = body.as_object().cloned().unwrap_or_default();
        queued.insert("wait".to_string(), Value::Bool(true));
        return super::background::spawn(
            super::background::Request {
                route: Route::ProjectShutdown,
                http: request.clone(),
                body: Value::Object(queued),
                project: project.clone(),
                operation_id: crate::operation::current().ok_or_else(|| {
                    ApiError::new(ErrorCode::Internal, "shutdown has no operation id")
                })?,
                target: format!("project:{project}"),
                peer_uid: crate::operation::actor().unwrap_or(0),
                peer: crate::operation::peer(),
                connection: crate::operation::connection(),
            },
            env.config,
            env.services,
            env.shutdown,
        );
    }

    if let Some(lease) = env
        .services
        .lease_manager
        .blocking_project_lease_in(&project)
    {
        if let Some(wait_ms) = body.get("wait_for_leases_ms").and_then(Value::as_u64) {
            env.services
                .lease_manager
                .wait_until_project_free(&project, Duration::from_millis(wait_ms));
        }
        if env
            .services
            .lease_manager
            .blocking_project_lease_in(&project)
            .is_some()
        {
            return Err(ApiError::new(
                ErrorCode::ProjectBusy,
                format!(
                    "project {project} is held by lease {} ({})",
                    lease.lease_id, lease.holder
                ),
            )
            .with_details(json!({
                "lease_id": lease.lease_id,
                "holder": lease.holder,
                "project": project,
            }))
            .with_hint("release the lease, wait for it to expire, or pass wait_for_leases_ms"));
        }
    }

    if mode == "down" && shared_daemon(&env.config.state_dir, &project)? {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "mode down stops the daemon, but this daemon serves other projects; use mode stop",
        ));
    }

    let deadline = Instant::now() + timeout;
    let mut results = Vec::new();
    let mut remaining = Vec::new();
    for target in targets(&env.config.state_dir, &project)? {
        let outcome = if Instant::now() >= deadline {
            Outcome::failed(
                target,
                ErrorCode::OperationTimeout,
                "shutdown budget exhausted".to_string(),
            )
        } else {
            apply_mode(mode, &target, env)
        };
        if !outcome.settled() {
            remaining.push(outcome.target.reference());
        }
        results.push(outcome.result());
    }

    if mode == "down" {
        env.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        crate::daemon::shutdown::SIGNAL_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        crate::daemon::shutdown::wake_shutdown_wait();
    }

    Ok(json!({
        "project": project,
        "mode": mode,
        "results": results,
        "remaining": remaining,
    }))
}

struct ShutdownTarget {
    sandbox: String,
    workspace: Option<String>,
}

impl ShutdownTarget {
    fn reference(&self) -> Value {
        match &self.workspace {
            Some(workspace) => json!({ "sandbox": self.sandbox, "workspace": workspace }),
            None => json!({ "sandbox": self.sandbox }),
        }
    }

    fn params(&self) -> Value {
        self.reference()
    }
}

struct Outcome {
    target: ShutdownTarget,
    state: &'static str,
    error: Option<Value>,
}

impl Outcome {
    fn failed(target: ShutdownTarget, code: ErrorCode, message: String) -> Self {
        Self {
            target,
            state: "failed",
            error: Some(json!({ "code": code.as_str(), "message": message })),
        }
    }

    fn settled(&self) -> bool {
        self.state != "failed"
    }

    fn result(&self) -> Value {
        let mut result = self.target.reference();
        result["state"] = Value::String(self.state.to_string());
        if let Some(error) = &self.error {
            result["error"] = error.clone();
        }
        result
    }
}

fn targets(state_dir: &std::path::Path, project: &str) -> Result<Vec<ShutdownTarget>, ApiError> {
    crate::registry::with_registry(state_dir, |registry| {
        let mut targets = Vec::new();
        let mut sandboxes = registry
            .sandboxes
            .values()
            .filter(|sandbox| crate::project::sandbox_project(&sandbox.metadata) == project)
            .collect::<Vec<_>>();
        sandboxes.sort_by(|left, right| left.metadata.id.cmp(&right.metadata.id));
        for sandbox in sandboxes {
            let mut workspaces = sandbox.workspaces.values().collect::<Vec<_>>();
            workspaces.sort_by(|left, right| left.id.cmp(&right.id));
            for workspace in workspaces {
                targets.push(ShutdownTarget {
                    sandbox: sandbox.metadata.id.clone(),
                    workspace: Some(workspace.id.clone()),
                });
            }
            targets.push(ShutdownTarget {
                sandbox: sandbox.metadata.id.clone(),
                workspace: None,
            });
        }
        Ok(targets)
    })
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))
}

fn shared_daemon(state_dir: &std::path::Path, project: &str) -> Result<bool, ApiError> {
    crate::registry::with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .any(|sandbox| crate::project::sandbox_project(&sandbox.metadata) != project))
    })
    .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))
}

fn apply_mode(mode: &str, target: &ShutdownTarget, env: &Env<'_>) -> Outcome {
    let done = |state: &'static str| Outcome {
        target: ShutdownTarget {
            sandbox: target.sandbox.clone(),
            workspace: target.workspace.clone(),
        },
        state,
        error: None,
    };
    let failed = |error: ApiError| Outcome {
        target: ShutdownTarget {
            sandbox: target.sandbox.clone(),
            workspace: target.workspace.clone(),
        },
        state: "failed",
        error: Some(json!({ "code": error.code.as_str(), "message": error.message })),
    };
    let status = match &target.workspace {
        Some(workspace) => {
            match crate::workspace::workspace_metadata(
                &env.config.state_dir,
                &target.sandbox,
                workspace,
            ) {
                Ok(metadata) => metadata.status.as_str().to_string(),
                Err(error) => {
                    return failed(ApiError::new(ErrorCode::Internal, format!("{error:#}")));
                }
            }
        }
        None => match crate::sandbox::sandbox_status(&env.config.state_dir, &target.sandbox) {
            Ok(report) => report.status.as_str().to_string(),
            Err(error) => {
                return failed(ApiError::new(ErrorCode::Internal, format!("{error:#}")));
            }
        },
    };
    if mode == "keep" {
        return done("kept");
    }
    if mode == "pause" {
        if status == "paused" {
            return done("already_paused");
        }
        if status == "stopped" {
            return done("already_stopped");
        }
        let (api_target, action) = match &target.workspace {
            Some(_) => (Target::Workspace, "workspace.pause"),
            None => (Target::Sandbox, "sandbox.pause"),
        };
        return match env.call(
            api_target,
            Some(&target.sandbox),
            target.workspace.as_deref(),
            action,
            target.params(),
        ) {
            Ok(_) => done("paused"),
            Err(error) => failed(error),
        };
    }
    if status == "stopped" {
        return done("already_stopped");
    }
    let (api_target, action) = match &target.workspace {
        Some(_) => (Target::Workspace, "workspace.stop"),
        None => (Target::Sandbox, "sandbox.stop"),
    };
    match env.call(
        api_target,
        Some(&target.sandbox),
        target.workspace.as_deref(),
        action,
        target.params(),
    ) {
        Ok(_) => done("stopped"),
        Err(error) => failed(error),
    }
}
