use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_protocol::capabilities::{DaemonInfo, HostInfo, ProtocolRange};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, Capabilities, ErrorCode};
use serde_json::{json, Map, Value};

use crate::daemon::dispatch;
use crate::daemon::services::DaemonServices;
use crate::daemon::DaemonConfig;
use crate::operation;
use crate::protocol;

use super::error::{self, Context, Target};
use super::routes::{Route, SandboxAction, WorkspaceAction};
use super::{ensure, operations};

pub(super) struct Env<'a> {
    pub(super) config: &'a DaemonConfig,
    pub(super) shutdown: &'a Arc<AtomicBool>,
    pub(super) services: &'a DaemonServices,
    pub(super) stream: &'a std::os::unix::net::UnixStream,
}

impl Env<'_> {
    pub(super) fn call(
        &self,
        target: Target,
        sandbox: Option<&str>,
        workspace: Option<&str>,
        action: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = protocol::Request {
            action: action.to_string(),
            params,
            operation_id: operation::current(),
        };
        dispatch::dispatch(
            request,
            self.config,
            self.shutdown,
            self.services,
            Some(self.stream),
        )
        .map_err(|error| {
            error::from_internal(
                &error,
                &Context {
                    target,
                    sandbox,
                    workspace,
                    action,
                },
            )
        })
    }
}

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        Route::DaemonInfo => daemon_info(env),
        Route::Health => {
            let health = env.call(Target::Daemon, None, None, "daemon.health", json!({}))?;
            Ok(json!({ "state": "ready", "detail": health }))
        }
        Route::WaitReady => {
            env.call(Target::Daemon, None, None, "ping", json!({}))?;
            Ok(json!({ "ready": true }))
        }
        Route::Operations => {
            let limit = request.query_u64("limit").unwrap_or(100).clamp(1, 1000) as usize;
            operations::list(
                &env.config.state_dir,
                limit,
                request.query.get("kind").map(String::as_str),
                request.query.get("state").map(String::as_str),
                request.query.get("target").map(String::as_str),
            )
        }
        Route::Operation(id) => operations::get(&env.config.state_dir, id),
        Route::OperationWait(id) => {
            let timeout = request.query_u64("timeout_ms").unwrap_or(30_000);
            let timeout = Duration::from_millis(timeout.clamp(1, 300_000));
            operations::wait(&env.config.state_dir, id, timeout)
        }
        Route::CancelOperation(id) => operations::cancel(&env.config.state_dir, id),
        Route::Events => Err(error::unsupported(
            "the event stream is not available in this build",
        )),
        Route::Sandboxes => env.call(Target::Sandbox, None, None, "sandbox.list", json!({})),
        Route::Sandbox(sandbox) => env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.status",
            json!({ "sandbox": sandbox }),
        ),
        Route::EnsureSandbox(sandbox) => ensure::sandbox(route, sandbox, body, env),
        Route::DeleteSandbox(sandbox) => env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.destroy",
            with_identity(body, "sandbox", sandbox, &[]),
        ),
        Route::SandboxAction(sandbox, action) => sandbox_action(route, sandbox, *action, body, env),
        Route::Workspaces(sandbox) => env.call(
            Target::Workspace,
            Some(sandbox),
            None,
            "workspace.list",
            json!({ "sandbox_id": sandbox }),
        ),
        Route::Workspace(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::EnsureWorkspace(sandbox, workspace) => {
            ensure::workspace(sandbox, workspace, body, env)
        }
        Route::DeleteWorkspace(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.destroy",
            with_identity(body, "sandbox", sandbox, &[("workspace", workspace)]),
        ),
        Route::WorkspaceAction(sandbox, workspace, action) => {
            workspace_action(sandbox, workspace, *action, request, body, env)
        }
        Route::Up | Route::Down => Err(error::unsupported(
            "project-file reconciliation over the control API is not available yet",
        )),
        Route::Doctor => {
            let repair = body.get("repair").and_then(Value::as_bool).unwrap_or(false);
            env.call(
                Target::Daemon,
                None,
                None,
                if repair {
                    "daemon.doctor.repair"
                } else {
                    "daemon.doctor"
                },
                json!({}),
            )
        }
    }
}

fn daemon_info(env: &Env<'_>) -> Result<Value, ApiError> {
    let mut capabilities = Capabilities::core();
    capabilities.cgroup_v2 = crate::doctor::cgroup_v2_available();
    capabilities.quota_images = crate::doctor::disk_backend_available();
    capabilities.idmapped_mounts = crate::doctor::idmapped_mounts_available();
    capabilities.seccomp = true;
    if crate::doctor::iptables_available() {
        capabilities.iptables_backend = Some(iptables_backend());
    }
    capabilities.events = false;
    capabilities.streaming = false;
    capabilities.leases = false;
    capabilities.process_api = false;
    capabilities.templates = false;
    capabilities.network_policy = false;
    capabilities.audit_chain = false;
    capabilities.apparmor = env.config.workspace_apparmor_profile.is_some();
    capabilities.selinux = env.config.workspace_selinux_label.is_some();
    let info = DaemonInfo {
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol: ProtocolRange { min: 1, max: 1 },
        capabilities,
        host: HostInfo {
            kernel: kernel_release(),
            distro_agnostic: true,
        },
        uptime_secs: env.services.started_at.elapsed().as_secs(),
    };
    serde_json::to_value(info).map_err(internal)
}

fn sandbox_action(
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
    };
    env.call(
        route.target(),
        Some(sandbox),
        None,
        action_name,
        with_identity(body, "sandbox", sandbox, &[]),
    )
}

fn workspace_action(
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
        WorkspaceAction::Resize => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resize",
            params(body),
        ),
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
            env.call(
                Target::Exec,
                Some(sandbox),
                Some(workspace),
                "workspace.exec",
                params,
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
        WorkspaceAction::SnapshotDelete => Err(error::unsupported(
            "deleting one named snapshot is not available; use snapshot GC",
        )),
        WorkspaceAction::Files | WorkspaceAction::Ls => Err(error::unsupported(
            "the binary file endpoint is not available in this build",
        )),
    }
}

fn wait_workspace(
    sandbox: &str,
    workspace: &str,
    request: &HttpRequest,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let condition = request
        .query
        .get("condition")
        .map(String::as_str)
        .or_else(|| request.query.get("wait").map(String::as_str))
        .unwrap_or("running");
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        let status = env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        )?;
        if condition_matches(&status, condition) {
            return Ok(json!({ "condition": condition, "satisfied": true, "workspace": status }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "workspace {workspace} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "condition": condition,
            })));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn condition_matches(status: &Value, condition: &str) -> bool {
    let state = status
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| status.get("state").and_then(Value::as_str))
        .unwrap_or_default();
    match condition {
        "running" => state == "running",
        "stopped" => state == "stopped",
        "absent" => false,
        _ => state == condition,
    }
}

pub(super) fn with_identity(body: &Value, key: &str, value: &str, extra: &[(&str, &str)]) -> Value {
    let mut object = body.as_object().cloned().unwrap_or_else(Map::new);
    object.insert(key.to_string(), Value::String(value.to_string()));
    for (name, value) in extra {
        object.insert((*name).to_string(), Value::String((*value).to_string()));
    }
    Value::Object(object)
}

pub(super) fn body_object(body: &Value) -> Map<String, Value> {
    body.as_object().cloned().unwrap_or_else(Map::new)
}

fn iptables_backend() -> String {
    std::fs::read_link("/etc/alternatives/iptables")
        .ok()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| name.contains("nft") || name.contains("legacy"))
        .map(|name| {
            if name.contains("nft") {
                "nft".to_string()
            } else {
                "legacy".to_string()
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}
