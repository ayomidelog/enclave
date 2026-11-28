use enclave_protocol::http::Method;
use enclave_protocol::{ApiError, ErrorCode};

use super::error::Target;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Route {
    DaemonInfo,
    Health,
    WaitReady,
    Preflight,
    Operations,
    Operation(String),
    OperationWait(String),
    CancelOperation(String),
    Events,
    Sandboxes,
    Sandbox(String),
    EnsureSandbox(String),
    DeleteSandbox(String),
    SandboxAction(String, SandboxAction),
    Workspaces(String),
    Workspace(String, String),
    EnsureWorkspace(String, String),
    DeleteWorkspace(String, String),
    WorkspaceAction(String, String, WorkspaceAction),
    Up,
    Down,
    Doctor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SandboxAction {
    Start,
    Stop,
    Pause,
    Resume,
    Resize,
    Update,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkspaceAction {
    Start,
    Stop,
    Resize,
    Update,
    Exec,
    Cp,
    Status,
    Stats,
    Wait,
    PortsList,
    PortPublish,
    PortUnpublish,
    Logs,
    Snapshots,
    SnapshotCreate,
    SnapshotRestore,
    SnapshotDelete,
    Keep,
    Files,
    Ls,
}

impl Route {
    pub(super) fn parse(method: Method, path: &str) -> Result<Self, ApiError> {
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        if segments.first() != Some(&"v1") {
            return Err(not_found(path));
        }
        let parts = &segments[1..];
        match (method, parts) {
            (Method::Get, ["daemon"]) => Ok(Self::DaemonInfo),
            (Method::Get, ["daemon", "health"]) => Ok(Self::Health),
            (Method::Get, ["daemon", "wait-ready"]) => Ok(Self::WaitReady),
            (Method::Get, ["host", "preflight"]) => Ok(Self::Preflight),
            (Method::Get, ["operations"]) => Ok(Self::Operations),
            (Method::Get, ["operations", id]) => Ok(Self::Operation(decode(id))),
            (Method::Get, ["operations", id, "wait"]) => Ok(Self::OperationWait(decode(id))),
            (Method::Post, ["operations", id, "cancel"]) => Ok(Self::CancelOperation(decode(id))),
            (Method::Get, ["events"]) => Ok(Self::Events),
            (Method::Get, ["sandboxes"]) => Ok(Self::Sandboxes),
            (Method::Get, ["sandboxes", sandbox]) => Ok(Self::Sandbox(decode(sandbox))),
            (Method::Put, ["sandboxes", sandbox]) => Ok(Self::EnsureSandbox(decode(sandbox))),
            (Method::Delete, ["sandboxes", sandbox]) => Ok(Self::DeleteSandbox(decode(sandbox))),
            (Method::Post, ["sandboxes", sandbox, action]) => Ok(Self::SandboxAction(
                decode(sandbox),
                sandbox_action(action)?,
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces"]) => {
                Ok(Self::Workspaces(decode(sandbox)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace]) => {
                Ok(Self::Workspace(decode(sandbox), decode(workspace)))
            }
            (Method::Put, ["sandboxes", sandbox, "workspaces", workspace]) => {
                Ok(Self::EnsureWorkspace(decode(sandbox), decode(workspace)))
            }
            (Method::Delete, ["sandboxes", sandbox, "workspaces", workspace]) => {
                Ok(Self::DeleteWorkspace(decode(sandbox), decode(workspace)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "status"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Status),
            ),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "stats"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Stats),
            ),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "wait"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Wait),
            ),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "ports"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::PortsList,
                ))
            }
            (Method::Delete, ["sandboxes", sandbox, "workspaces", workspace, "ports"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::PortUnpublish,
                ))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "snapshots"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::Snapshots,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "snapshots"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::SnapshotCreate,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, action]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    workspace_action(action)?,
                ))
            }
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", _name, "restore"],
            ) => Ok(Self::WorkspaceAction(
                decode(sandbox),
                decode(workspace),
                WorkspaceAction::SnapshotRestore,
            )),
            (
                Method::Delete,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", _name],
            ) => Ok(Self::WorkspaceAction(
                decode(sandbox),
                decode(workspace),
                WorkspaceAction::SnapshotDelete,
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "files"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Files),
            ),
            (Method::Put, ["sandboxes", sandbox, "workspaces", workspace, "files"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Files),
            ),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "ls"]) => Ok(
                Self::WorkspaceAction(decode(sandbox), decode(workspace), WorkspaceAction::Ls),
            ),
            (Method::Post, ["up"]) => Ok(Self::Up),
            (Method::Post, ["down"]) => Ok(Self::Down),
            (Method::Post, ["doctor"]) => Ok(Self::Doctor),
            _ => Err(not_found(path)),
        }
    }

    pub(super) fn policy_action(&self) -> &'static str {
        match self {
            Self::DaemonInfo | Self::Health | Self::WaitReady | Self::Preflight | Self::Events => {
                "daemon.health"
            }
            Self::Operations | Self::Operation(_) | Self::OperationWait(_) => "daemon.health",
            Self::CancelOperation(_) => "daemon.doctor",
            Self::Sandboxes => "sandbox.list",
            Self::Sandbox(_) => "sandbox.status",
            Self::EnsureSandbox(_) => "sandbox.create",
            Self::DeleteSandbox(_) => "sandbox.destroy",
            Self::SandboxAction(_, action) => match action {
                SandboxAction::Start => "sandbox.start",
                SandboxAction::Stop => "sandbox.stop",
                SandboxAction::Pause => "sandbox.pause",
                SandboxAction::Resume => "sandbox.resume",
                SandboxAction::Resize => "sandbox.resize",
                SandboxAction::Update => "sandbox.update",
            },
            Self::Workspaces(_) => "workspace.list",
            Self::Workspace(_, _) => "workspace.status",
            Self::EnsureWorkspace(_, _) => "workspace.create",
            Self::DeleteWorkspace(_, _) => "workspace.destroy",
            Self::WorkspaceAction(_, _, action) => match action {
                WorkspaceAction::Start => "workspace.start",
                WorkspaceAction::Stop => "workspace.stop",
                WorkspaceAction::Resize => "workspace.resize",
                WorkspaceAction::Update => "workspace.update",
                WorkspaceAction::Exec => "workspace.exec",
                WorkspaceAction::Cp => "workspace.cp",
                WorkspaceAction::Status => "workspace.status",
                WorkspaceAction::Stats => "workspace.stats",
                WorkspaceAction::Wait => "workspace.status",
                WorkspaceAction::PortsList => "workspace.port.list",
                WorkspaceAction::PortPublish => "workspace.port.publish",
                WorkspaceAction::PortUnpublish => "workspace.port.unpublish",
                WorkspaceAction::Logs => "workspace.logs",
                WorkspaceAction::Snapshots
                | WorkspaceAction::SnapshotCreate
                | WorkspaceAction::SnapshotDelete => "workspace.snapshot",
                WorkspaceAction::SnapshotRestore => "workspace.restore",
                WorkspaceAction::Keep => "workspace.update",
                WorkspaceAction::Files => "workspace.cp",
                WorkspaceAction::Ls => "workspace.status",
            },
            Self::Up => "sandbox.create",
            Self::Down => "sandbox.stop",
            Self::Doctor => "daemon.doctor",
        }
    }

    pub(super) fn target(&self) -> Target {
        match self {
            Self::Sandboxes
            | Self::Sandbox(_)
            | Self::EnsureSandbox(_)
            | Self::DeleteSandbox(_)
            | Self::SandboxAction(_, _) => Target::Sandbox,
            Self::Workspaces(_)
            | Self::Workspace(_, _)
            | Self::EnsureWorkspace(_, _)
            | Self::DeleteWorkspace(_, _)
            | Self::WorkspaceAction(_, _, _) => Target::Workspace,
            Self::Operations | Self::Operation(_) | Self::OperationWait(_) => Target::Operation,
            _ => Target::Daemon,
        }
    }

    pub(super) fn sandbox(&self) -> Option<&str> {
        match self {
            Self::Sandbox(sandbox)
            | Self::EnsureSandbox(sandbox)
            | Self::DeleteSandbox(sandbox)
            | Self::SandboxAction(sandbox, _)
            | Self::Workspaces(sandbox)
            | Self::Workspace(sandbox, _)
            | Self::EnsureWorkspace(sandbox, _)
            | Self::DeleteWorkspace(sandbox, _)
            | Self::WorkspaceAction(sandbox, _, _) => Some(sandbox),
            _ => None,
        }
    }

    pub(super) fn workspace(&self) -> Option<&str> {
        match self {
            Self::Workspace(_, workspace)
            | Self::EnsureWorkspace(_, workspace)
            | Self::DeleteWorkspace(_, workspace)
            | Self::WorkspaceAction(_, workspace, _) => Some(workspace),
            _ => None,
        }
    }

    pub(super) fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::EnsureSandbox(_)
                | Self::DeleteSandbox(_)
                | Self::SandboxAction(_, _)
                | Self::EnsureWorkspace(_, _)
                | Self::DeleteWorkspace(_, _)
                | Self::WorkspaceAction(
                    _,
                    _,
                    WorkspaceAction::Start
                        | WorkspaceAction::Stop
                        | WorkspaceAction::Resize
                        | WorkspaceAction::Update
                        | WorkspaceAction::PortPublish
                        | WorkspaceAction::PortUnpublish
                        | WorkspaceAction::SnapshotCreate
                        | WorkspaceAction::SnapshotRestore
                        | WorkspaceAction::SnapshotDelete
                        | WorkspaceAction::Keep
                )
                | Self::Up
                | Self::Down
                | Self::Doctor
                | Self::CancelOperation(_)
        )
    }

    pub(super) fn operation_kind(&self) -> &'static str {
        match self {
            Self::DaemonInfo => "daemon.info",
            Self::Health => "daemon.health",
            Self::WaitReady => "daemon.wait_ready",
            Self::Preflight => "host.preflight",
            Self::Operations | Self::Operation(_) => "operation.read",
            Self::OperationWait(_) => "operation.wait",
            Self::CancelOperation(_) => "operation.cancel",
            Self::Events => "events.stream",
            Self::Sandboxes => "sandbox.list",
            Self::Sandbox(_) => "sandbox.get",
            Self::EnsureSandbox(_) => "sandbox.ensure",
            Self::DeleteSandbox(_) => "sandbox.delete",
            Self::SandboxAction(_, action) => match action {
                SandboxAction::Start => "sandbox.start",
                SandboxAction::Stop => "sandbox.stop",
                SandboxAction::Pause => "sandbox.pause",
                SandboxAction::Resume => "sandbox.resume",
                SandboxAction::Resize => "sandbox.resize",
                SandboxAction::Update => "sandbox.update",
            },
            Self::Workspaces(_) => "workspace.list",
            Self::Workspace(_, _) => "workspace.get",
            Self::EnsureWorkspace(_, _) => "workspace.ensure",
            Self::DeleteWorkspace(_, _) => "workspace.delete",
            Self::WorkspaceAction(_, _, action) => match action {
                WorkspaceAction::Start => "workspace.start",
                WorkspaceAction::Stop => "workspace.stop",
                WorkspaceAction::Resize => "workspace.resize",
                WorkspaceAction::Update => "workspace.update",
                WorkspaceAction::Exec => "workspace.exec",
                WorkspaceAction::Cp => "workspace.cp",
                WorkspaceAction::Status => "workspace.status",
                WorkspaceAction::Stats => "workspace.stats",
                WorkspaceAction::Wait => "workspace.wait",
                WorkspaceAction::PortsList | WorkspaceAction::PortPublish => {
                    "workspace.port.publish"
                }
                WorkspaceAction::PortUnpublish => "workspace.port.unpublish",
                WorkspaceAction::Logs => "workspace.logs",
                WorkspaceAction::Snapshots | WorkspaceAction::SnapshotCreate => {
                    "workspace.snapshot"
                }
                WorkspaceAction::SnapshotRestore => "workspace.restore",
                WorkspaceAction::SnapshotDelete => "workspace.snapshot",
                WorkspaceAction::Keep => "workspace.keep",
                WorkspaceAction::Files => "files.read",
                WorkspaceAction::Ls => "files.list",
            },
            Self::Up => "up",
            Self::Down => "down",
            Self::Doctor => "doctor",
        }
    }
}

fn decode(raw: &str) -> String {
    raw.replace("%20", " ").replace("%2F", "/")
}

fn sandbox_action(raw: &str) -> Result<SandboxAction, ApiError> {
    match raw {
        "start" => Ok(SandboxAction::Start),
        "stop" => Ok(SandboxAction::Stop),
        "pause" => Ok(SandboxAction::Pause),
        "resume" => Ok(SandboxAction::Resume),
        "resize" => Ok(SandboxAction::Resize),
        "update" => Ok(SandboxAction::Update),
        _ => Err(not_found(raw)),
    }
}

fn workspace_action(raw: &str) -> Result<WorkspaceAction, ApiError> {
    match raw {
        "start" => Ok(WorkspaceAction::Start),
        "stop" => Ok(WorkspaceAction::Stop),
        "resize" => Ok(WorkspaceAction::Resize),
        "update" => Ok(WorkspaceAction::Update),
        "exec" => Ok(WorkspaceAction::Exec),
        "cp" => Ok(WorkspaceAction::Cp),
        "ports" => Ok(WorkspaceAction::PortPublish),
        "logs" => Ok(WorkspaceAction::Logs),
        "keep" => Ok(WorkspaceAction::Keep),
        _ => Err(not_found(raw)),
    }
}

fn not_found(path: &str) -> ApiError {
    ApiError::new(
        ErrorCode::PathNotFound,
        format!("no control API route for {path}"),
    )
    .with_hint("see schemas/v1/openapi.json for the v1 surface")
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/routes.rs"]
mod tests;
