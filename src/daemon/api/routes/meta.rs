use super::*;

impl Route {
    pub(in crate::daemon::api) fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::EnsureSandbox(_)
                | Self::CreateSandbox
                | Self::DeleteSandbox(_)
                | Self::SandboxAction(_, _)
                | Self::CreateWorkspace(_)
                | Self::EnsureWorkspace(_, _)
                | Self::DeleteWorkspace(_, _)
                | Self::ProcessSignal(_, _, _)
                | Self::ProcessKill(_, _, _)
                | Self::ProcessKillAll(_, _)
                | Self::JobCancel(_, _, _)
                | Self::WorkspaceAction(
                    _,
                    _,
                    WorkspaceAction::Start
                        | WorkspaceAction::Stop
                        | WorkspaceAction::Pause
                        | WorkspaceAction::Resume
                        | WorkspaceAction::Resize
                        | WorkspaceAction::Update
                        | WorkspaceAction::Clone
                        | WorkspaceAction::Exec
                        | WorkspaceAction::Cp
                        | WorkspaceAction::PortPublish
                        | WorkspaceAction::PortUnpublish
                        | WorkspaceAction::SnapshotCreate
                        | WorkspaceAction::SnapshotRestore
                        | WorkspaceAction::SnapshotDelete(_)
                        | WorkspaceAction::SnapshotGc
                        | WorkspaceAction::SnapshotExport(_)
                        | WorkspaceAction::SnapshotImport
                        | WorkspaceAction::Keep
                        | WorkspaceAction::Remove
                        | WorkspaceAction::CommandBegin
                        | WorkspaceAction::CommandEnd
                        | WorkspaceAction::ExecCancel
                )
                | Self::WorkspaceNetworkSet(_, _)
                | Self::WorkspaceNetworkMonitor(_, _)
                | Self::WorkspaceNetworkRulesAdd(_, _)
                | Self::WorkspaceNetworkRuleRemove(_, _, _)
                | Self::WorkspaceNetworkMode(_, _)
                | Self::WorkspaceNetworkProfileSave(_, _, _)
                | Self::WorkspaceNetworkProfileUse(_, _, _)
                | Self::NetworkFeedSet
                | Self::NetworkListRollback(_)
                | Self::NetworkBlock
                | Self::NetworkCaInit
                | Self::NetworkCaRotate
                | Self::NetworkCaAttach
                | Self::NetworkCaDetach
                | Self::NetworkListCreate
                | Self::NetworkListRefresh
                | Self::NetworkListVersion(_)
                | Self::NetworkListEntries(_)
                | Self::NetworkListChannel(_)
                | Self::NetworkListDelete(_)
                | Self::NetworkListDeleteVersion(_, _)
                | Self::NetworkProfileWrite(_)
                | Self::NetworkProfileDelete(_)
                | Self::SnapshotImportStream(_, _)
                | Self::Up
                | Self::Down
                | Self::Doctor
                | Self::Drain
                | Self::DaemonStop
                | Self::LogLevel
                | Self::CancelOperation(_)
                | Self::AcquireLease
                | Self::ReleaseLease(_)
                | Self::RenewLease(_)
                | Self::ExecStream(_, _)
                | Self::BuildTemplate
                | Self::BuildTemplateFile
                | Self::InstantiateTemplate(_, _)
                | Self::RemoveTemplate(_, _)
                | Self::PluginInstall
                | Self::PluginConfigSet(_)
                | Self::PluginEnable(_)
                | Self::PluginDisable(_)
                | Self::PluginKey(_)
                | Self::PolicyAllow
                | Self::PolicyDeny
                | Self::PolicyClear
                | Self::PolicySetDefault
                | Self::RegistryRepair
                | Self::SandboxWipe
                | Self::WorkspaceWipe
                | Self::SandboxTemplateBuild
                | Self::SandboxTemplateRemove(_)
                | Self::TemplateExport(_, _)
                | Self::TemplateImport
                | Self::TemplateFetch
                | Self::StartMany
                | Self::CreateProject
                | Self::ProjectRemove(_)
                | Self::ProjectRole(_, _)
                | Self::ProjectCeilingSet(_)
                | Self::ProjectShutdown
        )
    }

    /// Routes served by upgrading the connection to a framed stream rather
    /// than answering it. A stream's operation lasts as long as its command
    /// or transfer does, which is a different lifetime from a lifecycle
    /// mutation: streams are registered as in-flight operations for
    /// visibility and cancellation, but they must not block work that only
    /// waits for lifecycle operations to finish, above all the reconciler,
    /// whose whole job is to keep making progress while the daemon is busy.
    pub(in crate::daemon::api) fn is_stream(&self) -> bool {
        matches!(
            self,
            Self::ExecStream(_, _)
                | Self::FileStream(_, _)
                | Self::FileUploadStream(_, _)
                | Self::LogStream(_, _)
                | Self::StatsStream(_, _)
                | Self::SnapshotArchiveStream(_, _, _)
                | Self::SnapshotImportStream(_, _)
                | Self::WorkspaceNetworkLogStream(_, _)
                | Self::NetworkLogStream
                | Self::Events
        )
    }

    /// Mutations that may run in the background after a 202 response.
    ///
    /// Streams and leases need the request connection, and cancellation needs
    /// to reach an operation that is already running, so those stay synchronous.
    pub(in crate::daemon::api) fn supports_async(&self) -> bool {
        self.is_mutating()
            && !matches!(
                self,
                Self::AcquireLease
                    | Self::ExecStream(_, _)
                    | Self::CancelOperation(_)
                    | Self::SnapshotImportStream(_, _)
            )
    }

    pub(in crate::daemon::api) fn operation_kind(&self) -> &'static str {
        match self {
            Self::DaemonInfo => "daemon.info",
            Self::Drain => "daemon.drain",
            Self::DaemonStop => "shutdown",
            Self::LogLevel => "daemon.log_level",
            Self::StartupReport => "daemon.startup_report",
            Self::Health => "daemon.health",
            Self::WaitReady => "daemon.wait_ready",
            Self::Preflight => "host.preflight",
            Self::HealthLive => "health.live",
            Self::HealthReady => "health.ready",
            Self::DetailedHealth => "health.detailed",
            Self::Metrics => "metrics.scrape",
            Self::Stats => "stats.list",
            Self::Audit => "audit.list",
            Self::AuditExport => "audit.export",
            Self::AuditVerify => "audit.verify",
            Self::Leases => "lease.list",
            Self::Templates => "template.list",
            Self::Plugins => "plugin.list",
            Self::PluginInstall => "plugin.install",
            Self::Plugin(_) => "plugin.permissions",
            Self::PluginEnable(_) => "plugin.enable",
            Self::PluginDisable(_) => "plugin.disable",
            Self::PluginLogs(_) => "plugin.logs",
            Self::PluginConfig(_) | Self::PluginConfigSet(_) => "plugin.config",
            Self::PluginKeys => "plugin.key.list",
            Self::PluginKey(_) => "plugin.key.remove",
            Self::Template(_, _) => "template.get",
            Self::Projects => "project.list",
            Self::CreateProject => "project.create",
            Self::Project(_) => "project.get",
            Self::ProjectShutdown => "project.shutdown",
            Self::ProjectRemove(_) => "project.remove",
            Self::ProjectRole(_, _) => "project.role",
            Self::ProjectCeilingGet(_) | Self::ProjectCeilingSet(_) => "project.ceiling",
            Self::ProjectUsage(_) => "project.usage",
            Self::ProjectUsageHistory(_) => "project.usage.history",
            Self::BuildTemplate | Self::BuildTemplateFile => "template.build",
            Self::InstantiateTemplate(_, _) => "template.instantiate",
            Self::RemoveTemplate(_, _) => "template.remove",
            Self::PolicyGet => "policy.get",
            Self::PolicyAllow => "policy.allow",
            Self::PolicyDeny => "policy.deny",
            Self::PolicyClear => "policy.clear",
            Self::PolicySetDefault => "policy.set_default",
            Self::RegistryRepair => "registry.repair",
            Self::SandboxWipe => "sandbox.wipe",
            Self::WorkspaceWipe => "workspace.wipe",
            Self::SandboxTemplateList => "sandbox.template.list",
            Self::SandboxTemplateBuild => "sandbox.template.build",
            Self::SandboxTemplateRemove(_) => "sandbox.template.remove",
            Self::TemplateExport(_, _) => "template.export",
            Self::TemplateImport => "template.import",
            Self::TemplateFetch => "template.fetch",
            Self::AcquireLease => "lease.acquire",
            Self::Lease(_) => "lease.get",
            Self::ReleaseLease(_) => "lease.release",
            Self::RenewLease(_) => "lease.renew",
            Self::Operations | Self::Operation(_) => "operation.read",
            Self::OperationLogs(_) => "operation.logs",
            Self::OperationWait(_) => "operation.wait",
            Self::CancelOperation(_) => "operation.cancel",
            Self::Events => "events.stream",
            Self::Sandboxes => "sandbox.list",
            Self::CreateSandbox => "sandbox.create",
            Self::Sandbox(_) => "sandbox.get",
            Self::SandboxStats(_) => "sandbox.stats",
            Self::SandboxServices(_) => "sandbox.services",
            Self::MeshLinks(_) | Self::MeshLinkCreate(_) | Self::MeshLinkDelete(_) => {
                "sandbox.mesh"
            }
            Self::SandboxWait(_) => "sandbox.wait",
            Self::EnsureSandbox(_) => "sandbox.ensure",
            Self::DeleteSandbox(_) => "sandbox.delete",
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
            Self::Workspaces(_) => "workspace.list",
            Self::CreateWorkspace(_) => "workspace.create",
            Self::Workspace(_, _) => "workspace.get",
            Self::EnsureWorkspace(_, _) => "workspace.ensure",
            Self::DeleteWorkspace(_, _) => "workspace.delete",
            Self::Processes(_, _) => "workspace.processes",
            Self::Process(_, _, _) => "workspace.process.get",
            Self::ProcessKillAll(_, _) => "workspace.process.kill_all",
            Self::ProcessSignal(_, _, _) => "workspace.process.signal",
            Self::ProcessKill(_, _, _) => "workspace.process.kill",
            Self::Jobs(_, _) => "workspace.jobs",
            Self::WorkspacesAll => "workspace.list",
            Self::ProcessesAll => "process.list",
            Self::StartMany => "workspace.start_many",
            Self::JobCancel(_, _, _) => "workspace.job.cancel",
            Self::ExecStream(_, _) => "workspace.exec.stream",
            Self::FileStream(_, _) => "workspace.files.stream",
            Self::FileUploadStream(_, _) => "workspace.files.upload",
            Self::LogStream(_, _) => "workspace.logs.stream",
            Self::StatsStream(_, _) => "workspace.stats.stream",
            Self::SnapshotVerify(_, _, _) => "workspace.snapshot.verify",
            Self::SnapshotDiff(_, _) => "workspace.snapshot.diff",
            Self::SnapshotArchiveStream(_, _, _) => "workspace.snapshot.archive",
            Self::SnapshotImportStream(_, _) => "workspace.snapshot.import",
            Self::WorkspaceNetworkGet(_, _) => "workspace.network.get",
            Self::WorkspaceNetworkSet(_, _) => "workspace.network.set",
            Self::WorkspaceNetworkMonitor(_, _) => "workspace.network.monitor",
            Self::WorkspaceNetworkRulesAdd(_, _) => "workspace.network.rules.add",
            Self::WorkspaceNetworkRuleRemove(_, _, _) => "workspace.network.rules.remove",
            Self::WorkspaceNetworkMode(_, _) => "workspace.network.mode",
            Self::WorkspaceNetworkValidate(_, _) => "workspace.network.validate",
            Self::WorkspaceNetworkExplain(_, _) => "workspace.network.explain",
            Self::WorkspaceNetworkProfileSave(_, _, _) => "workspace.network.profile.save",
            Self::WorkspaceNetworkProfileUse(_, _, _) => "workspace.network.profile.use",
            Self::WorkspaceNetworkSummary(_, _) => "workspace.network.summary",
            Self::WorkspaceNetworkLog(_, _) => "workspace.network.log",
            Self::NetworkValidate => "network.validate",
            Self::NetworkExplain => "network.explain",
            Self::NetworkLog => "network.log",
            Self::NetworkLogStream => "network.log.stream",
            Self::WorkspaceNetworkLogStream(_, _) => "workspace.network.log.stream",
            Self::NetworkReport => "network.report",
            Self::NetworkSummary => "network.summary",
            Self::NetworkListCreate => "network.lists.create",
            Self::NetworkListRefresh => "network.lists.refresh",
            Self::NetworkListCatalog => "network.lists.catalog",
            Self::NetworkListShow(_) => "network.lists.show",
            Self::NetworkListVersion(_) => "network.lists.version",
            Self::NetworkListEntries(_) => "network.lists.entries",
            Self::NetworkListChannel(_) => "network.lists.channel",
            Self::NetworkListDelete(_) => "network.lists.delete",
            Self::NetworkListDeleteVersion(_, _) => "network.lists.delete_version",
            Self::NetworkListDiff(_) => "network.lists.diff",
            Self::NetworkListRollback(_) => "network.lists.rollback",
            Self::NetworkFeedCatalog => "network.feeds.catalog",
            Self::NetworkFeedSet => "network.feeds.set",
            Self::NetworkPresetCatalog => "network.presets.catalog",
            Self::NetworkPresetShow(_) => "network.presets.show",
            Self::NetworkBlock => "network.block",
            Self::NetworkCaShow => "network.ca.show",
            Self::NetworkCaInit => "network.ca.init",
            Self::NetworkCaRotate => "network.ca.rotate",
            Self::NetworkCaStatus => "network.ca.status",
            Self::NetworkCaAttach => "network.ca.attach",
            Self::NetworkCaDetach => "network.ca.detach",
            Self::NetworkStats => "network.stats",
            Self::NetworkSystemLayerShow => "network.layers.system.show",
            Self::NetworkSystemLayerSet => "network.layers.system.set",
            Self::NetworkSystemLayerClear => "network.layers.system.clear",
            Self::NetworkProjectLayerShow => "network.layers.project.show",
            Self::NetworkProjectLayerSet => "network.layers.project.set",
            Self::NetworkProjectLayerClear => "network.layers.project.clear",
            Self::NetworkLearnShow => "network.learn.show",
            Self::NetworkLearnGenerate => "network.learn.generate",
            Self::NetworkProfileCatalog => "network.profiles.catalog",
            Self::NetworkProfileShow(_) => "network.profiles.show",
            Self::NetworkProfileWrite(_) => "network.profiles.write",
            Self::NetworkProfileDelete(_) => "network.profiles.delete",
            Self::WorkspaceRuntime(_, _) => "workspace.runtime",
            Self::WorkspaceAction(_, _, action) => match action {
                WorkspaceAction::Start => "workspace.start",
                WorkspaceAction::Stop => "workspace.stop",
                WorkspaceAction::Pause => "workspace.pause",
                WorkspaceAction::Resume => "workspace.resume",
                WorkspaceAction::Resize => "workspace.resize",
                WorkspaceAction::Update => "workspace.update",
                WorkspaceAction::Clone => "workspace.clone",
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
                WorkspaceAction::SnapshotDelete(_) => "workspace.snapshot.delete",
                WorkspaceAction::SnapshotGc => "workspace.snapshot.gc",
                WorkspaceAction::SnapshotExport(_) => "workspace.snapshot.export",
                WorkspaceAction::SnapshotImport => "workspace.snapshot.import",
                WorkspaceAction::Remove => "workspace.remove",
                WorkspaceAction::CommandBegin => "workspace.command.begin",
                WorkspaceAction::CommandEnd => "workspace.command.end",
                WorkspaceAction::ExecCancel => "workspace.exec.cancel",
                WorkspaceAction::Keep => "workspace.keep",
                WorkspaceAction::Files => "files.read",
                WorkspaceAction::Ls => "files.list",
                WorkspaceAction::FileStat => "files.stat",
                WorkspaceAction::FileMkdir => "files.mkdir",
                WorkspaceAction::FileRemove => "files.remove",
                WorkspaceAction::FileRename => "files.rename",
                WorkspaceAction::FileCopy => "files.copy",
                WorkspaceAction::FileChecksum => "files.checksum",
            },
            Self::Up => "up",
            Self::Down => "down",
            Self::Doctor => "daemon.doctor",
        }
    }
}
