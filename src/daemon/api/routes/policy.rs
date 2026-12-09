use super::*;

impl Route {
    pub(in crate::daemon::api) fn policy_action(&self) -> &'static str {
        match self {
            Self::DaemonInfo => "daemon.info",
            Self::Drain => "daemon.drain",
            Self::DaemonStop => "shutdown",
            Self::LogLevel => "daemon.log_level",
            Self::Health
            | Self::DetailedHealth
            | Self::Metrics
            | Self::Stats
            | Self::HealthLive
            | Self::HealthReady
            | Self::WaitReady
            | Self::Preflight
            | Self::Audit
            | Self::AuditExport
            | Self::AuditVerify
            | Self::Leases
            | Self::Templates
            | Self::Template(_, _)
            | Self::Plugins
            | Self::Plugin(_)
            | Self::PluginLogs(_)
            | Self::PluginConfig(_)
            | Self::PluginKeys
            | Self::Events
            | Self::StartupReport => "plugin.list",
            Self::PluginInstall => "plugin.install",
            Self::PluginConfigSet(_) => "plugin.config.set",
            Self::PluginEnable(_) => "plugin.enable",
            Self::PluginDisable(_) => "plugin.disable",
            Self::PluginKey(_) => "plugin.key.remove",
            Self::Projects => "project.list",
            Self::Project(_) | Self::ProjectUsage(_) | Self::ProjectUsageHistory(_) => {
                "project.get"
            }
            Self::ProjectShutdown => "project.shutdown",
            Self::ProjectRemove(_) => "project.remove",
            Self::CreateProject => "project.create",
            Self::ProjectRole(_, _) => "project.role",
            Self::ProjectCeilingGet(_) | Self::ProjectCeilingSet(_) => "project.ceiling",
            Self::Operations
            | Self::Operation(_)
            | Self::OperationLogs(_)
            | Self::OperationWait(_) => "daemon.health",
            Self::CancelOperation(_) => "daemon.doctor",
            Self::AcquireLease | Self::Lease(_) | Self::ReleaseLease(_) | Self::RenewLease(_) => {
                "daemon.health"
            }
            Self::BuildTemplate | Self::BuildTemplateFile => "workspace.snapshot",
            Self::InstantiateTemplate(_, _) => "workspace.create",
            Self::RemoveTemplate(_, _) => "workspace.snapshot",
            Self::TemplateExport(_, _) => "template.export",
            Self::TemplateImport => "template.import",
            Self::TemplateFetch => "template.fetch",
            Self::PolicyGet => "policy.get",
            Self::PolicyAllow => "policy.allow",
            Self::PolicyDeny => "policy.deny",
            Self::PolicyClear => "policy.clear",
            Self::PolicySetDefault => "policy.set_default",
            Self::RegistryRepair => "registry.repair",
            Self::SandboxTemplateList => "sandbox.template.list",
            Self::SandboxTemplateBuild => "sandbox.template.build",
            Self::SandboxTemplateRemove(_) => "sandbox.template.remove",
            Self::SandboxWipe => "sandbox.wipe",
            Self::WorkspaceWipe => "workspace.wipe",
            Self::Sandboxes => "sandbox.list",
            Self::CreateSandbox => "sandbox.create",
            Self::Sandbox(_)
            | Self::SandboxWait(_)
            | Self::SandboxStats(_)
            | Self::SandboxServices(_) => "sandbox.status",
            Self::MeshLinks(_) | Self::MeshLinkCreate(_) | Self::MeshLinkDelete(_) => {
                "sandbox.mesh"
            }
            Self::EnsureSandbox(_) => "sandbox.create",
            Self::DeleteSandbox(_) => "sandbox.destroy",
            Self::SandboxAction(_, action) => match action {
                SandboxAction::Start => "sandbox.start",
                SandboxAction::Stop => "sandbox.stop",
                SandboxAction::Pause => "sandbox.pause",
                SandboxAction::Resume => "sandbox.resume",
                SandboxAction::Resize => "sandbox.resize",
                SandboxAction::Update => "sandbox.update",
                SandboxAction::Remove => "sandbox.remove",
                SandboxAction::ExecSetup => "sandbox.exec_setup",
            },
            Self::Workspaces(_) | Self::WorkspacesAll => "workspace.list",
            Self::CreateWorkspace(_) => "workspace.create",
            Self::Workspace(_, _) => "workspace.status",
            Self::EnsureWorkspace(_, _) => "workspace.create",
            Self::DeleteWorkspace(_, _) => "workspace.destroy",
            Self::SnapshotVerify(_, _, _) | Self::SnapshotDiff(_, _) => "workspace.snapshot",
            Self::SnapshotArchiveStream(_, _, _) | Self::SnapshotImportStream(_, _) => {
                "workspace.snapshot"
            }
            Self::ExecStream(_, _) => "workspace.exec",
            Self::FileStream(_, _) => "workspace.cp",
            Self::FileUploadStream(_, _) => "workspace.cp",
            Self::LogStream(_, _) => "workspace.logs",
            Self::StatsStream(_, _) => "workspace.status",
            Self::WorkspaceNetworkGet(_, _)
            | Self::WorkspaceNetworkSummary(_, _)
            | Self::WorkspaceNetworkLog(_, _)
            | Self::WorkspaceNetworkLogStream(_, _)
            | Self::WorkspaceNetworkValidate(_, _)
            | Self::WorkspaceNetworkExplain(_, _) => "network.read",
            Self::WorkspaceNetworkSet(_, _)
            | Self::WorkspaceNetworkMonitor(_, _)
            | Self::WorkspaceNetworkRulesAdd(_, _)
            | Self::WorkspaceNetworkRuleRemove(_, _, _)
            | Self::WorkspaceNetworkProfileSave(_, _, _)
            | Self::WorkspaceNetworkProfileUse(_, _, _) => "network.write.workspace",
            Self::WorkspaceNetworkMode(_, _) => "network.mode.set",
            Self::NetworkValidate => "network.validate",
            Self::NetworkExplain => "network.explain",
            Self::NetworkLog | Self::NetworkLogStream | Self::NetworkReport => "network.read",
            Self::NetworkSummary => "network.read",
            Self::NetworkLearnShow | Self::NetworkLearnGenerate => "network.read",
            Self::NetworkProfileCatalog | Self::NetworkProfileShow(_) => "network.read",
            Self::NetworkProfileWrite(_) | Self::NetworkProfileDelete(_) => "network.lists.write",
            Self::NetworkListCreate => "network.lists.write",
            Self::NetworkListRefresh => "network.lists.write",
            Self::NetworkListCatalog | Self::NetworkListShow(_) => "network.read",
            Self::NetworkCaShow => "network.read",
            Self::NetworkCaStatus => "network.read",
            Self::NetworkCaInit
            | Self::NetworkCaRotate
            | Self::NetworkCaAttach
            | Self::NetworkCaDetach => "network.ca.manage",
            Self::NetworkStats => "network.read",
            Self::NetworkSystemLayerShow => "network.read",
            Self::NetworkSystemLayerSet | Self::NetworkSystemLayerClear => "network.write.system",
            Self::NetworkProjectLayerShow => "network.read",
            Self::NetworkProjectLayerSet | Self::NetworkProjectLayerClear => {
                "network.write.project"
            }
            Self::NetworkListVersion(_)
            | Self::NetworkListEntries(_)
            | Self::NetworkListChannel(_)
            | Self::NetworkListDelete(_)
            | Self::NetworkListDeleteVersion(_, _)
            | Self::NetworkListRollback(_)
            | Self::NetworkFeedSet => "network.lists.write",
            Self::NetworkBlock => "network.write.system",
            Self::NetworkListDiff(_)
            | Self::NetworkFeedCatalog
            | Self::NetworkPresetCatalog
            | Self::NetworkPresetShow(_) => "network.read",
            Self::WorkspaceRuntime(_, _) => "workspace.status",
            Self::Processes(_, _) | Self::Process(_, _, _) | Self::Jobs(_, _) => "workspace.status",
            Self::ProcessesAll => "process.list",
            Self::StartMany => "workspace.start_many",
            Self::ProcessSignal(_, _, _)
            | Self::ProcessKill(_, _, _)
            | Self::ProcessKillAll(_, _) => "workspace.exec",
            Self::JobCancel(_, _, _) => "workspace.exec",
            Self::WorkspaceAction(_, _, action) => match action {
                WorkspaceAction::Start => "workspace.start",
                WorkspaceAction::Stop => "workspace.stop",
                WorkspaceAction::Pause => "workspace.pause",
                WorkspaceAction::Resume => "workspace.resume",
                WorkspaceAction::Resize => "workspace.resize",
                WorkspaceAction::Update => "workspace.update",
                WorkspaceAction::Clone => "workspace.create",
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
                | WorkspaceAction::SnapshotDelete(_) => "workspace.snapshot",
                WorkspaceAction::SnapshotGc => "workspace.snapshot.gc",
                WorkspaceAction::SnapshotExport(_) => "workspace.snapshot.export",
                WorkspaceAction::SnapshotImport => "workspace.snapshot.import",
                WorkspaceAction::SnapshotRestore => "workspace.restore",
                WorkspaceAction::Keep => "workspace.update",
                WorkspaceAction::Files => "workspace.cp",
                WorkspaceAction::Ls => "workspace.status",
                WorkspaceAction::FileStat
                | WorkspaceAction::FileMkdir
                | WorkspaceAction::FileRemove
                | WorkspaceAction::FileRename
                | WorkspaceAction::FileCopy
                | WorkspaceAction::FileChecksum => "workspace.cp",
                WorkspaceAction::Remove => "workspace.remove",
                WorkspaceAction::CommandBegin => "workspace.command.begin",
                WorkspaceAction::CommandEnd => "workspace.command.end",
                WorkspaceAction::ExecCancel => "workspace.exec.cancel",
            },
            Self::Up => "sandbox.create",
            Self::Down => "sandbox.stop",
            Self::Doctor => "daemon.doctor",
        }
    }
}
