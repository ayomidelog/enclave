use super::*;

impl Route {
    pub(in crate::daemon::api) fn target(&self) -> Target {
        match self {
            Self::Sandboxes
            | Self::CreateSandbox
            | Self::Sandbox(_)
            | Self::SandboxStats(_)
            | Self::SandboxServices(_)
            | Self::MeshLinks(_)
            | Self::MeshLinkCreate(_)
            | Self::MeshLinkDelete(_)
            | Self::SandboxWait(_)
            | Self::EnsureSandbox(_)
            | Self::DeleteSandbox(_)
            | Self::SandboxAction(_, _) => Target::Sandbox,
            Self::Workspaces(_)
            | Self::WorkspacesAll
            | Self::Workspace(_, _)
            | Self::CreateWorkspace(_)
            | Self::EnsureWorkspace(_, _)
            | Self::DeleteWorkspace(_, _)
            | Self::WorkspaceAction(_, _, _)
            | Self::Processes(_, _)
            | Self::Process(_, _, _)
            | Self::ProcessSignal(_, _, _)
            | Self::ProcessKill(_, _, _)
            | Self::ProcessKillAll(_, _)
            | Self::Jobs(_, _)
            | Self::JobCancel(_, _, _)
            | Self::SnapshotVerify(_, _, _)
            | Self::SnapshotDiff(_, _)
            | Self::SnapshotArchiveStream(_, _, _)
            | Self::SnapshotImportStream(_, _)
            | Self::WorkspaceNetworkGet(_, _)
            | Self::WorkspaceNetworkSet(_, _)
            | Self::WorkspaceNetworkSummary(_, _)
            | Self::WorkspaceNetworkLog(_, _)
            | Self::WorkspaceNetworkLogStream(_, _)
            | Self::WorkspaceNetworkMonitor(_, _)
            | Self::WorkspaceNetworkRulesAdd(_, _)
            | Self::WorkspaceNetworkRuleRemove(_, _, _)
            | Self::WorkspaceNetworkMode(_, _)
            | Self::WorkspaceNetworkValidate(_, _)
            | Self::WorkspaceNetworkExplain(_, _)
            | Self::WorkspaceNetworkProfileSave(_, _, _)
            | Self::WorkspaceNetworkProfileUse(_, _, _)
            | Self::WorkspaceRuntime(_, _) => Target::Workspace,
            Self::Operations
            | Self::Operation(_)
            | Self::OperationLogs(_)
            | Self::OperationWait(_) => Target::Operation,
            _ => Target::Daemon,
        }
    }

    pub(in crate::daemon::api) fn sandbox(&self) -> Option<&str> {
        match self {
            Self::Sandbox(sandbox)
            | Self::SandboxStats(sandbox)
            | Self::SandboxServices(sandbox)
            | Self::MeshLinks(sandbox)
            | Self::MeshLinkCreate(sandbox)
            | Self::MeshLinkDelete(sandbox)
            | Self::SandboxWait(sandbox)
            | Self::EnsureSandbox(sandbox)
            | Self::DeleteSandbox(sandbox)
            | Self::SandboxAction(sandbox, _)
            | Self::Workspaces(sandbox)
            | Self::Workspace(sandbox, _)
            | Self::EnsureWorkspace(sandbox, _)
            | Self::DeleteWorkspace(sandbox, _)
            | Self::WorkspaceAction(sandbox, _, _)
            | Self::CreateWorkspace(sandbox)
            | Self::ExecStream(sandbox, _)
            | Self::FileStream(sandbox, _)
            | Self::LogStream(sandbox, _)
            | Self::StatsStream(sandbox, _)
            | Self::Processes(sandbox, _)
            | Self::Process(sandbox, _, _)
            | Self::ProcessSignal(sandbox, _, _)
            | Self::ProcessKill(sandbox, _, _)
            | Self::ProcessKillAll(sandbox, _)
            | Self::Jobs(sandbox, _)
            | Self::JobCancel(sandbox, _, _)
            | Self::SnapshotVerify(sandbox, _, _)
            | Self::SnapshotDiff(sandbox, _)
            | Self::SnapshotArchiveStream(sandbox, _, _)
            | Self::SnapshotImportStream(sandbox, _)
            | Self::WorkspaceNetworkGet(sandbox, _)
            | Self::WorkspaceNetworkSet(sandbox, _)
            | Self::WorkspaceNetworkSummary(sandbox, _)
            | Self::WorkspaceNetworkLog(sandbox, _)
            | Self::WorkspaceNetworkLogStream(sandbox, _)
            | Self::WorkspaceNetworkMonitor(sandbox, _)
            | Self::WorkspaceNetworkRulesAdd(sandbox, _)
            | Self::WorkspaceNetworkRuleRemove(sandbox, _, _)
            | Self::WorkspaceNetworkMode(sandbox, _)
            | Self::WorkspaceNetworkValidate(sandbox, _)
            | Self::WorkspaceNetworkExplain(sandbox, _)
            | Self::WorkspaceNetworkProfileSave(sandbox, _, _)
            | Self::WorkspaceNetworkProfileUse(sandbox, _, _)
            | Self::WorkspaceRuntime(sandbox, _) => Some(sandbox),
            _ => None,
        }
    }

    pub(in crate::daemon::api) fn workspace(&self) -> Option<&str> {
        match self {
            Self::Workspace(_, workspace)
            | Self::EnsureWorkspace(_, workspace)
            | Self::DeleteWorkspace(_, workspace)
            | Self::WorkspaceAction(_, workspace, _)
            | Self::ExecStream(_, workspace)
            | Self::FileStream(_, workspace)
            | Self::LogStream(_, workspace)
            | Self::StatsStream(_, workspace)
            | Self::Processes(_, workspace)
            | Self::Process(_, workspace, _)
            | Self::ProcessSignal(_, workspace, _)
            | Self::ProcessKill(_, workspace, _)
            | Self::ProcessKillAll(_, workspace)
            | Self::Jobs(_, workspace)
            | Self::JobCancel(_, workspace, _)
            | Self::SnapshotVerify(_, workspace, _)
            | Self::SnapshotDiff(_, workspace)
            | Self::SnapshotArchiveStream(_, workspace, _)
            | Self::SnapshotImportStream(_, workspace)
            | Self::WorkspaceNetworkGet(_, workspace)
            | Self::WorkspaceNetworkSet(_, workspace)
            | Self::WorkspaceNetworkSummary(_, workspace)
            | Self::WorkspaceNetworkLog(_, workspace)
            | Self::WorkspaceNetworkLogStream(_, workspace)
            | Self::WorkspaceNetworkMonitor(_, workspace)
            | Self::WorkspaceNetworkRulesAdd(_, workspace)
            | Self::WorkspaceNetworkRuleRemove(_, workspace, _)
            | Self::WorkspaceNetworkMode(_, workspace)
            | Self::WorkspaceNetworkValidate(_, workspace)
            | Self::WorkspaceNetworkExplain(_, workspace)
            | Self::WorkspaceNetworkProfileSave(_, workspace, _)
            | Self::WorkspaceNetworkProfileUse(_, workspace, _)
            | Self::WorkspaceRuntime(_, workspace) => Some(workspace),
            _ => None,
        }
    }

    /// The audit target for routes without path identity, from path names or
    /// the body, mirroring what the action-based audit recorded.
    pub(in crate::daemon::api) fn detail_target(&self, body: &serde_json::Value) -> Option<String> {
        let field = |names: &[&str]| {
            names
                .iter()
                .find_map(|name| body.get(*name).and_then(serde_json::Value::as_str))
                .map(str::to_string)
        };
        match self {
            Self::CreateSandbox => field(&["name"]),
            Self::BuildTemplate | Self::BuildTemplateFile | Self::InstantiateTemplate(_, _) => {
                match (
                    field(&["sandbox", "sandbox_id"]),
                    field(&["workspace", "workspace_id", "name"]),
                ) {
                    (Some(sandbox), Some(workspace)) => Some(format!("{sandbox}/{workspace}")),
                    (Some(sandbox), None) => Some(sandbox),
                    _ => None,
                }
            }
            Self::TemplateExport(name, _) | Self::RemoveTemplate(name, _) => Some(name.clone()),
            Self::SandboxTemplateBuild => field(&["sandbox", "sandbox_id"]),
            Self::SandboxTemplateRemove(name) => Some(name.clone()),
            Self::PluginEnable(name) | Self::PluginDisable(name) | Self::PluginKey(name) => {
                Some(name.clone())
            }
            _ => None,
        }
    }
}
