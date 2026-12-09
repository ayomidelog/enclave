#[derive(Debug, Clone, Copy)]
pub(super) enum Action {
    Ping,
    DaemonHealth,
    NetworkLog,
    NetworkSummary,
    AuditList,
    AuditVerify,
    PluginList,
    PluginInstall,
    PluginEnable,
    PluginDisable,
    PluginLogs,
    PluginConfig,
    PluginPermissions,
    PluginKeyList,
    PluginKeyRemove,
    DaemonDoctor,
    DaemonDoctorRepair,
    Init,
    SandboxCreate,
    SandboxUpdate,
    /// Change the resource limits of an existing sandbox.
    ///
    /// Distinct from `SandboxUpdate`, which reconciles a sandbox's definition from an
    /// Enclavefile and never fails on a value the sandbox already has. A resize is an
    /// explicit operator request, so it is refused when it would put the sandbox over
    /// its own budget or set a limit nothing could run inside.
    SandboxResize,
    SandboxStart,
    SandboxStop,
    SandboxPause,
    SandboxResume,
    SandboxStatus,
    SandboxDestroy,
    SandboxWipe,
    SandboxList,
    SandboxRemove,
    SandboxExecSetup,
    SandboxTemplateBuild,
    SandboxTemplateList,
    SandboxTemplateRemove,
    ProcessList,
    WorkspaceCreate,
    WorkspaceClone,
    WorkspaceStart,
    WorkspaceStartMany,
    WorkspaceStop,
    WorkspacePause,
    WorkspaceResume,
    WorkspaceDestroy,
    WorkspaceWipe,
    WorkspaceStatus,
    WorkspaceStats,
    WorkspaceStatsList,
    WorkspaceList,
    WorkspaceRemove,
    WorkspaceUpdate,
    WorkspaceNetworkGet,
    WorkspaceNetworkSet,
    WorkspaceNetworkSummary,
    WorkspaceNetworkLog,
    WorkspaceNetworkMonitor,
    WorkspaceNetworkRulesAdd,
    WorkspaceNetworkRuleRemove,
    WorkspaceNetworkMode,
    WorkspaceNetworkValidate,
    WorkspaceNetworkExplain,
    WorkspaceNetworkProfileSave,
    WorkspaceNetworkProfileUse,
    WorkspaceResize,
    WorkspaceExec,
    /// Stop the command a workspace is currently running.
    WorkspaceExecCancel,
    WorkspaceCommandBegin,
    WorkspaceCommandEnd,
    WorkspaceJobsList,
    WorkspaceCp,
    WorkspacePortPublish,
    WorkspacePortUnpublish,
    WorkspacePortList,
    WorkspaceRuntime,
    WorkspaceLogs,
    WorkspaceSnapshot,
    WorkspaceSnapshotList,
    WorkspaceRestore,
    WorkspaceSnapshotGc,
    WorkspaceSnapshotDelete,
    WorkspaceSnapshotVerify,
    WorkspaceSnapshotDiff,
    TemplateBuild,
    TemplateBuildFile,
    TemplateList,
    TemplateGet,
    TemplateInstantiate,
    TemplateRemove,
    TemplateExport,
    TemplateImport,
    TemplateFetch,
    NetworkFeedsSet,
    NetworkListsRollback,
    NetworkBlock,
    NetworkCaInit,
    NetworkCaRotate,
    NetworkCaAttach,
    NetworkCaDetach,
    WorkspaceSnapshotExport,
    WorkspaceSnapshotImport,
    RegistryRepair,
    PolicyGet,
    PolicySetDefault,
    PolicyAllow,
    PolicyDeny,
    PolicyClear,
    Shutdown,
}

impl Action {
    /// Actions scoped to one sandbox, or to every workspace it holds.
    pub(super) fn is_sandbox_lifecycle(self) -> bool {
        matches!(
            self,
            Self::SandboxCreate
                | Self::SandboxUpdate
                | Self::SandboxResize
                | Self::SandboxStart
                | Self::SandboxStop
                | Self::SandboxPause
                | Self::SandboxResume
                | Self::SandboxDestroy
                | Self::SandboxRemove
                | Self::SandboxExecSetup
                | Self::SandboxTemplateBuild
                | Self::SandboxTemplateRemove
                // The bulk start touches every workspace it is given, so it is
                // treated as a sandbox-wide operation rather than one workspace.
                | Self::WorkspaceStartMany
        )
    }

    /// Actions scoped to one workspace.
    pub(super) fn is_workspace_lifecycle(self) -> bool {
        matches!(
            self,
            Self::WorkspaceCreate
                | Self::WorkspaceClone
                | Self::WorkspaceStart
                | Self::WorkspaceStop
                | Self::WorkspacePause
                | Self::WorkspaceResume
                | Self::WorkspaceDestroy
                | Self::WorkspaceRemove
                | Self::WorkspaceUpdate
                | Self::WorkspaceNetworkSet
                | Self::WorkspaceNetworkMonitor
                | Self::WorkspaceNetworkRulesAdd
                | Self::WorkspaceNetworkRuleRemove
                | Self::WorkspaceNetworkMode
                | Self::WorkspaceNetworkProfileSave
                | Self::WorkspaceNetworkProfileUse
                | Self::WorkspaceResize
                | Self::WorkspaceRestore
                | Self::WorkspaceSnapshot
                | Self::WorkspaceSnapshotGc
                | Self::WorkspaceSnapshotDelete
                | Self::WorkspaceSnapshotExport
                | Self::WorkspaceSnapshotImport
                | Self::TemplateBuild
                | Self::TemplateBuildFile
                | Self::TemplateInstantiate
                | Self::TemplateExport
                | Self::TemplateImport
                | Self::TemplateFetch
                | Self::WorkspacePortPublish
                | Self::WorkspacePortUnpublish
        )
    }

    /// Actions that touch every sandbox, or the registry itself.
    pub(super) fn is_global_lifecycle(self) -> bool {
        matches!(
            self,
            Self::SandboxWipe
                | Self::WorkspaceWipe
                | Self::RegistryRepair
                | Self::DaemonDoctorRepair
        )
    }

    pub(super) fn parse(raw: &str) -> Result<Self> {
        let action = match raw {
            "ping" => Self::Ping,
            "daemon.health" => Self::DaemonHealth,
            "network.log" => Self::NetworkLog,
            "network.summary" => Self::NetworkSummary,
            "audit.list" => Self::AuditList,
            "audit.verify" => Self::AuditVerify,
            "plugin.list" => Self::PluginList,
            "plugin.install" => Self::PluginInstall,
            "plugin.enable" => Self::PluginEnable,
            "plugin.disable" => Self::PluginDisable,
            "plugin.logs" => Self::PluginLogs,
            "plugin.config.get" => Self::PluginConfig,
            "plugin.config.set" => Self::PluginConfig,
            "plugin.permissions" => Self::PluginPermissions,
            "plugin.key.list" => Self::PluginKeyList,
            "plugin.key.remove" => Self::PluginKeyRemove,
            "daemon.doctor" => Self::DaemonDoctor,
            "daemon.doctor.repair" => Self::DaemonDoctorRepair,
            "init" => Self::Init,
            "sandbox.create" => Self::SandboxCreate,
            "sandbox.update" => Self::SandboxUpdate,
            "sandbox.resize" => Self::SandboxResize,
            "sandbox.start" => Self::SandboxStart,
            "sandbox.stop" => Self::SandboxStop,
            "sandbox.pause" => Self::SandboxPause,
            "sandbox.resume" => Self::SandboxResume,
            "sandbox.status" => Self::SandboxStatus,
            "sandbox.destroy" => Self::SandboxDestroy,
            "sandbox.wipe" => Self::SandboxWipe,
            "sandbox.list" => Self::SandboxList,
            "sandbox.remove" => Self::SandboxRemove,
            "sandbox.exec_setup" => Self::SandboxExecSetup,
            "sandbox.template.build" => Self::SandboxTemplateBuild,
            "sandbox.template.list" => Self::SandboxTemplateList,
            "sandbox.template.remove" => Self::SandboxTemplateRemove,
            "process.list" => Self::ProcessList,
            "workspace.create" => Self::WorkspaceCreate,
            "workspace.clone" => Self::WorkspaceClone,
            "workspace.start" => Self::WorkspaceStart,
            "workspace.start_many" => Self::WorkspaceStartMany,
            "workspace.stop" => Self::WorkspaceStop,
            "workspace.pause" => Self::WorkspacePause,
            "workspace.resume" => Self::WorkspaceResume,
            "workspace.destroy" => Self::WorkspaceDestroy,
            "workspace.wipe" => Self::WorkspaceWipe,
            "workspace.status" => Self::WorkspaceStatus,
            "workspace.stats" => Self::WorkspaceStats,
            "workspace.stats.list" => Self::WorkspaceStatsList,
            "workspace.list" => Self::WorkspaceList,
            "workspace.remove" => Self::WorkspaceRemove,
            "workspace.update" | "workspace.update_auth" => Self::WorkspaceUpdate,
            "workspace.network.get" => Self::WorkspaceNetworkGet,
            "workspace.network.set" => Self::WorkspaceNetworkSet,
            "workspace.network.summary" => Self::WorkspaceNetworkSummary,
            "workspace.network.log" => Self::WorkspaceNetworkLog,
            "workspace.network.monitor" => Self::WorkspaceNetworkMonitor,
            "workspace.network.rules.add" => Self::WorkspaceNetworkRulesAdd,
            "workspace.network.rules.remove" => Self::WorkspaceNetworkRuleRemove,
            "workspace.network.mode" => Self::WorkspaceNetworkMode,
            "workspace.network.validate" => Self::WorkspaceNetworkValidate,
            "workspace.network.explain" => Self::WorkspaceNetworkExplain,
            "workspace.network.profile.save" => Self::WorkspaceNetworkProfileSave,
            "workspace.network.profile.use" => Self::WorkspaceNetworkProfileUse,
            "workspace.resize" => Self::WorkspaceResize,
            "workspace.exec" => Self::WorkspaceExec,
            "workspace.exec.cancel" => Self::WorkspaceExecCancel,
            "workspace.command.begin" => Self::WorkspaceCommandBegin,
            "workspace.command.end" => Self::WorkspaceCommandEnd,
            "workspace.jobs.list" => Self::WorkspaceJobsList,
            "workspace.cp" => Self::WorkspaceCp,
            "workspace.port.publish" => Self::WorkspacePortPublish,
            "workspace.port.unpublish" => Self::WorkspacePortUnpublish,
            "workspace.port.list" => Self::WorkspacePortList,
            "workspace.runtime" => Self::WorkspaceRuntime,
            "workspace.logs" => Self::WorkspaceLogs,
            "workspace.snapshot" => Self::WorkspaceSnapshot,
            "workspace.snapshot.list" => Self::WorkspaceSnapshotList,
            "workspace.restore" => Self::WorkspaceRestore,
            "workspace.snapshot.gc" => Self::WorkspaceSnapshotGc,
            "workspace.snapshot.delete" => Self::WorkspaceSnapshotDelete,
            "workspace.snapshot.verify" => Self::WorkspaceSnapshotVerify,
            "template.build" => Self::TemplateBuild,
            "template.build_file" => Self::TemplateBuildFile,
            "template.list" => Self::TemplateList,
            "template.get" => Self::TemplateGet,
            "template.instantiate" => Self::TemplateInstantiate,
            "template.remove" => Self::TemplateRemove,
            "template.export" => Self::TemplateExport,
            "template.import" => Self::TemplateImport,
            "template.fetch" => Self::TemplateFetch,
            "network.feeds.set" => Self::NetworkFeedsSet,
            "network.lists.rollback" => Self::NetworkListsRollback,
            "network.block" => Self::NetworkBlock,
            "network.ca.init" => Self::NetworkCaInit,
            "network.ca.rotate" => Self::NetworkCaRotate,
            "network.ca.attach" => Self::NetworkCaAttach,
            "network.ca.detach" => Self::NetworkCaDetach,
            "workspace.snapshot.diff" => Self::WorkspaceSnapshotDiff,
            "workspace.snapshot.export" => Self::WorkspaceSnapshotExport,
            "workspace.snapshot.import" => Self::WorkspaceSnapshotImport,
            "registry.repair" => Self::RegistryRepair,
            "policy.get" => Self::PolicyGet,
            "policy.set_default" => Self::PolicySetDefault,
            "policy.allow" => Self::PolicyAllow,
            "policy.deny" => Self::PolicyDeny,
            "policy.clear" => Self::PolicyClear,
            "shutdown" => Self::Shutdown,
            _ => {
                return Err(crate::error::coded(
                    crate::error::ErrorCode::InvalidRequest,
                    format!("unknown action '{}'", raw),
                ))
            }
        };
        Ok(action)
    }
}
use anyhow::Result;
