use enclave_protocol::http::Method;
use enclave_protocol::{ApiError, ErrorCode};

use super::error::Target;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Route {
    DaemonInfo,
    Drain,
    DaemonStop,
    LogLevel,
    StartupReport,
    Health,
    WaitReady,
    Preflight,
    HealthLive,
    HealthReady,
    DetailedHealth,
    Metrics,
    Stats,
    Audit,
    AuditExport,
    AuditVerify,
    Templates,
    Template(String, String),
    Plugins,
    Projects,
    CreateProject,
    PluginInstall,
    Plugin(String),
    PluginEnable(String),
    PluginDisable(String),
    PluginLogs(String),
    PluginConfig(String),
    PluginConfigSet(String),
    PluginKeys,
    PluginKey(String),
    Project(String),
    ProjectRemove(String),
    ProjectShutdown,
    ProjectRole(String, u32),
    ProjectCeilingGet(String),
    ProjectCeilingSet(String),
    ProjectUsage(String),
    BuildTemplate,
    BuildTemplateFile,
    InstantiateTemplate(String, String),
    RemoveTemplate(String, String),
    Leases,
    AcquireLease,
    Lease(String),
    ReleaseLease(String),
    RenewLease(String),
    Operations,
    Operation(String),
    OperationLogs(String),
    OperationWait(String),
    CancelOperation(String),
    Events,
    Sandboxes,
    CreateSandbox,
    Sandbox(String),
    SandboxStats(String),
    SandboxWait(String),
    EnsureSandbox(String),
    DeleteSandbox(String),
    SandboxAction(String, SandboxAction),
    Workspaces(String),
    CreateWorkspace(String),
    Workspace(String, String),
    EnsureWorkspace(String, String),
    DeleteWorkspace(String, String),
    WorkspaceAction(String, String, WorkspaceAction),
    ExecStream(String, String),
    FileStream(String, String),
    LogStream(String, String),
    StatsStream(String, String),
    SnapshotArchiveStream(String, String, String),
    SnapshotImportStream(String, String),
    Processes(String, String),
    Process(String, String, u32),
    ProcessSignal(String, String, u32),
    ProcessKill(String, String, u32),
    ProcessKillAll(String, String),
    Jobs(String, String),
    JobCancel(String, String, String),
    SnapshotVerify(String, String, String),
    SnapshotDiff(String, String),
    ProcessesAll,
    StartMany,
    WorkspacesAll,
    PolicyGet,
    PolicyAllow,
    PolicyDeny,
    PolicyClear,
    PolicySetDefault,
    RegistryRepair,
    SandboxWipe,
    WorkspaceWipe,
    SandboxTemplateList,
    SandboxTemplateBuild,
    SandboxTemplateRemove(String),
    TemplateExport(String, String),
    TemplateImport,
    TemplateFetch,
    WorkspaceNetworkGet(String, String),
    WorkspaceNetworkSet(String, String),
    WorkspaceNetworkSummary(String, String),
    WorkspaceNetworkLog(String, String),
    WorkspaceNetworkMonitor(String, String),
    WorkspaceNetworkRulesAdd(String, String),
    WorkspaceNetworkRuleRemove(String, String, String),
    WorkspaceNetworkMode(String, String),
    WorkspaceNetworkValidate(String, String),
    WorkspaceNetworkExplain(String, String),
    WorkspaceNetworkProfileSave(String, String, String),
    WorkspaceNetworkProfileUse(String, String, String),
    WorkspaceNetworkLogStream(String, String),
    NetworkLogStream,
    NetworkReport,
    NetworkValidate,
    NetworkExplain,
    NetworkLog,
    NetworkSummary,
    NetworkListCreate,
    NetworkListRefresh,
    NetworkListCatalog,
    NetworkListShow(String),
    NetworkListVersion(String),
    NetworkListEntries(String),
    NetworkListChannel(String),
    NetworkListDelete(String),
    NetworkListDeleteVersion(String, String),
    NetworkListDiff(String),
    NetworkListRollback(String),
    NetworkFeedCatalog,
    NetworkFeedSet,
    NetworkPresetCatalog,
    NetworkPresetShow(String),
    NetworkBlock,
    NetworkCaShow,
    NetworkCaInit,
    NetworkCaRotate,
    NetworkCaStatus,
    NetworkCaAttach,
    NetworkCaDetach,
    NetworkStats,
    NetworkSystemLayerShow,
    NetworkSystemLayerSet,
    NetworkSystemLayerClear,
    NetworkProjectLayerShow,
    NetworkProjectLayerSet,
    NetworkProjectLayerClear,
    NetworkLearnShow,
    NetworkLearnGenerate,
    NetworkProfileCatalog,
    NetworkProfileShow(String),
    NetworkProfileWrite(String),
    NetworkProfileDelete(String),
    WorkspaceRuntime(String, String),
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
    Remove,
    ExecSetup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WorkspaceAction {
    Start,
    Stop,
    Pause,
    Resume,
    Resize,
    Update,
    Clone,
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
    SnapshotDelete(String),
    SnapshotGc,
    SnapshotExport(String),
    SnapshotImport,
    ExecCancel,
    Keep,
    Files,
    Ls,
    Remove,
    CommandBegin,
    CommandEnd,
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
            (Method::Post, ["daemon", "drain"]) => Ok(Self::Drain),
            (Method::Post, ["daemon", "stop"]) => Ok(Self::DaemonStop),
            (Method::Post, ["daemon", "log-level"]) => Ok(Self::LogLevel),
            (Method::Get, ["daemon", "wait-ready"]) => Ok(Self::WaitReady),
            (Method::Get, ["daemon", "startup-report"]) => Ok(Self::StartupReport),
            (Method::Get, ["host", "preflight"]) => Ok(Self::Preflight),
            (Method::Get, ["health", "live"]) => Ok(Self::HealthLive),
            (Method::Get, ["health", "ready"]) => Ok(Self::HealthReady),
            (Method::Get, ["health"]) => Ok(Self::DetailedHealth),
            (Method::Get, ["metrics"]) => Ok(Self::Metrics),
            (Method::Get, ["stats"]) => Ok(Self::Stats),
            (Method::Get, ["audit"]) => Ok(Self::Audit),
            (Method::Get, ["audit", "export"]) => Ok(Self::AuditExport),
            (Method::Get, ["audit", "verify"]) => Ok(Self::AuditVerify),
            (Method::Get, ["leases"]) => Ok(Self::Leases),
            (Method::Post, ["leases"]) => Ok(Self::AcquireLease),
            (Method::Get, ["leases", id]) => Ok(Self::Lease(decode(id))),
            (Method::Delete, ["leases", id]) => Ok(Self::ReleaseLease(decode(id))),
            (Method::Post, ["leases", id, "renew"]) => Ok(Self::RenewLease(decode(id))),
            (Method::Get, ["templates"]) => Ok(Self::Templates),
            (Method::Get, ["plugins"]) => Ok(Self::Plugins),
            (Method::Post, ["plugins", "install"]) => Ok(Self::PluginInstall),
            (Method::Get, ["plugins", "keys"]) => Ok(Self::PluginKeys),
            (Method::Delete, ["plugins", "keys", name]) => Ok(Self::PluginKey(decode(name))),
            (Method::Get, ["plugins", name]) => Ok(Self::Plugin(decode(name))),
            (Method::Get, ["plugins", name, "logs"]) => Ok(Self::PluginLogs(decode(name))),
            (Method::Get, ["plugins", name, "config"]) => Ok(Self::PluginConfig(decode(name))),
            (Method::Put, ["plugins", name, "config"]) => Ok(Self::PluginConfigSet(decode(name))),
            (Method::Post, ["plugins", name, "enable"]) => Ok(Self::PluginEnable(decode(name))),
            (Method::Post, ["plugins", name, "disable"]) => Ok(Self::PluginDisable(decode(name))),
            (Method::Get, ["projects"]) => Ok(Self::Projects),
            (Method::Post, ["projects"]) => Ok(Self::CreateProject),
            (Method::Get, ["projects", name]) => Ok(Self::Project(decode(name))),
            (Method::Delete, ["projects", name]) => Ok(Self::ProjectRemove(decode(name))),
            (Method::Put, ["projects", name, "members", uid]) => {
                Ok(Self::ProjectRole(decode(name), parse_pid(uid)?))
            }
            (Method::Delete, ["projects", name, "members", uid]) => {
                Ok(Self::ProjectRole(decode(name), parse_pid(uid)?))
            }
            (Method::Get, ["projects", name, "usage"]) => Ok(Self::ProjectUsage(decode(name))),
            (Method::Get, ["projects", name, "ceiling"]) => {
                Ok(Self::ProjectCeilingGet(decode(name)))
            }
            (Method::Put, ["projects", name, "ceiling"]) => {
                Ok(Self::ProjectCeilingSet(decode(name)))
            }
            (Method::Post, ["project", "shutdown"]) => Ok(Self::ProjectShutdown),
            (Method::Post, ["templates"]) => Ok(Self::BuildTemplate),
            (Method::Post, ["templates", "build"]) => Ok(Self::BuildTemplateFile),
            (Method::Get, ["templates", name, version]) => {
                Ok(Self::Template(decode(name), decode(version)))
            }
            (Method::Post, ["templates", name, version, "instantiate"]) => {
                Ok(Self::InstantiateTemplate(decode(name), decode(version)))
            }
            (Method::Delete, ["templates", name, version]) => {
                Ok(Self::RemoveTemplate(decode(name), decode(version)))
            }
            (Method::Get, ["operations"]) => Ok(Self::Operations),
            (Method::Get, ["operations", id]) => Ok(Self::Operation(decode(id))),
            (Method::Get, ["operations", id, "logs"]) => Ok(Self::OperationLogs(decode(id))),
            (Method::Get, ["operations", id, "wait"]) => Ok(Self::OperationWait(decode(id))),
            (Method::Post, ["operations", id, "cancel"]) => Ok(Self::CancelOperation(decode(id))),
            (Method::Get, ["events"]) => Ok(Self::Events),
            (Method::Get, ["sandboxes"]) => Ok(Self::Sandboxes),
            (Method::Get, ["sandboxes", sandbox]) => Ok(Self::Sandbox(decode(sandbox))),
            (Method::Get, ["sandboxes", sandbox, "stats"]) => {
                Ok(Self::SandboxStats(decode(sandbox)))
            }
            (Method::Get, ["sandboxes", sandbox, "wait"]) => Ok(Self::SandboxWait(decode(sandbox))),
            (Method::Put, ["sandboxes", sandbox]) => Ok(Self::EnsureSandbox(decode(sandbox))),
            (Method::Delete, ["sandboxes", sandbox]) => Ok(Self::DeleteSandbox(decode(sandbox))),
            (Method::Post, ["sandboxes", sandbox, "workspaces"]) => {
                Ok(Self::CreateWorkspace(decode(sandbox)))
            }
            (Method::Post, ["sandboxes", sandbox, action]) => Ok(Self::SandboxAction(
                decode(sandbox),
                sandbox_action(action)?,
            )),
            (Method::Post, ["sandboxes"]) => Ok(Self::CreateSandbox),
            (Method::Post, ["sandboxes", "wipe"]) => Ok(Self::SandboxWipe),
            (Method::Post, ["workspaces", "wipe"]) => Ok(Self::WorkspaceWipe),
            (Method::Get, ["processes"]) => Ok(Self::ProcessesAll),
            (Method::Get, ["workspaces"]) => Ok(Self::WorkspacesAll),
            (Method::Post, ["workspaces", "start-many"]) => Ok(Self::StartMany),
            (Method::Get, ["policy"]) => Ok(Self::PolicyGet),
            (Method::Post, ["policy", "allow"]) => Ok(Self::PolicyAllow),
            (Method::Post, ["policy", "deny"]) => Ok(Self::PolicyDeny),
            (Method::Post, ["policy", "clear"]) => Ok(Self::PolicyClear),
            (Method::Put, ["policy", "default"]) => Ok(Self::PolicySetDefault),
            (Method::Post, ["registry", "repair"]) => Ok(Self::RegistryRepair),
            (Method::Get, ["sandbox-templates"]) => Ok(Self::SandboxTemplateList),
            (Method::Post, ["sandbox-templates"]) => Ok(Self::SandboxTemplateBuild),
            (Method::Delete, ["sandbox-templates", name]) => {
                Ok(Self::SandboxTemplateRemove(decode(name)))
            }
            (Method::Post, ["templates", name, version, "export"]) => {
                Ok(Self::TemplateExport(decode(name), decode(version)))
            }
            (Method::Post, ["templates", "import"]) => Ok(Self::TemplateImport),
            (Method::Post, ["templates", "fetch"]) => Ok(Self::TemplateFetch),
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
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "snapshots", "diff"]) => {
                Ok(Self::SnapshotDiff(decode(sandbox), decode(workspace)))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "snapshots", "gc"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::SnapshotGc,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "command", "begin"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::CommandBegin,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "command", "end"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::CommandEnd,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "exec", "cancel"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::ExecCancel,
                ))
            }
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", name, "export"],
            ) => Ok(Self::WorkspaceAction(
                decode(sandbox),
                decode(workspace),
                WorkspaceAction::SnapshotExport(decode(name)),
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", "import"],
            ) => Ok(Self::WorkspaceAction(
                decode(sandbox),
                decode(workspace),
                WorkspaceAction::SnapshotImport,
            )),
            (
                Method::Get,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", name, "verify"],
            ) => Ok(Self::SnapshotVerify(
                decode(sandbox),
                decode(workspace),
                decode(name),
            )),
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "snapshots"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::SnapshotCreate,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "exec", "stream"]) => {
                Ok(Self::ExecStream(decode(sandbox), decode(workspace)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "files", "stream"]) => {
                Ok(Self::FileStream(decode(sandbox), decode(workspace)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "logs", "stream"]) => {
                Ok(Self::LogStream(decode(sandbox), decode(workspace)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "stats", "stream"]) => {
                Ok(Self::StatsStream(decode(sandbox), decode(workspace)))
            }
            (
                Method::Get,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", name, "archive"],
            ) => Ok(Self::SnapshotArchiveStream(
                decode(sandbox),
                decode(workspace),
                decode(name),
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", "import-stream"],
            ) => Ok(Self::SnapshotImportStream(
                decode(sandbox),
                decode(workspace),
            )),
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
                ["sandboxes", sandbox, "workspaces", workspace, "snapshots", name],
            ) => Ok(Self::WorkspaceAction(
                decode(sandbox),
                decode(workspace),
                WorkspaceAction::SnapshotDelete(decode(name)),
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "runtime"]) => {
                Ok(Self::WorkspaceRuntime(decode(sandbox), decode(workspace)))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "network"]) => Ok(
                Self::WorkspaceNetworkGet(decode(sandbox), decode(workspace)),
            ),
            (Method::Put, ["sandboxes", sandbox, "workspaces", workspace, "network"]) => Ok(
                Self::WorkspaceNetworkSet(decode(sandbox), decode(workspace)),
            ),
            (
                Method::Get,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "summary"],
            ) => Ok(Self::WorkspaceNetworkSummary(
                decode(sandbox),
                decode(workspace),
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "network", "log"]) => Ok(
                Self::WorkspaceNetworkLog(decode(sandbox), decode(workspace)),
            ),
            (
                Method::Get,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "log", "stream"],
            ) => Ok(Self::WorkspaceNetworkLogStream(
                decode(sandbox),
                decode(workspace),
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "monitor"],
            ) => Ok(Self::WorkspaceNetworkMonitor(
                decode(sandbox),
                decode(workspace),
            )),
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "network", "rules"]) => {
                Ok(Self::WorkspaceNetworkRulesAdd(
                    decode(sandbox),
                    decode(workspace),
                ))
            }
            (
                Method::Delete,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "rules", id],
            ) => Ok(Self::WorkspaceNetworkRuleRemove(
                decode(sandbox),
                decode(workspace),
                decode(id),
            )),
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "network", "mode"]) => {
                Ok(Self::WorkspaceNetworkMode(
                    decode(sandbox),
                    decode(workspace),
                ))
            }
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "validate"],
            ) => Ok(Self::WorkspaceNetworkValidate(
                decode(sandbox),
                decode(workspace),
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "explain"],
            ) => Ok(Self::WorkspaceNetworkExplain(
                decode(sandbox),
                decode(workspace),
            )),
            (
                Method::Put,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "profile", name],
            ) => Ok(Self::WorkspaceNetworkProfileSave(
                decode(sandbox),
                decode(workspace),
                decode(name),
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "network", "profile", name, "use"],
            ) => Ok(Self::WorkspaceNetworkProfileUse(
                decode(sandbox),
                decode(workspace),
                decode(name),
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "processes"]) => {
                Ok(Self::Processes(decode(sandbox), decode(workspace)))
            }
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "processes", "kill-all"],
            ) => Ok(Self::ProcessKillAll(decode(sandbox), decode(workspace))),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "processes", pid]) => Ok(
                Self::Process(decode(sandbox), decode(workspace), parse_pid(pid)?),
            ),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "processes", pid, "signal"],
            ) => Ok(Self::ProcessSignal(
                decode(sandbox),
                decode(workspace),
                parse_pid(pid)?,
            )),
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "processes", pid, "kill"],
            ) => Ok(Self::ProcessKill(
                decode(sandbox),
                decode(workspace),
                parse_pid(pid)?,
            )),
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "jobs"]) => {
                Ok(Self::Jobs(decode(sandbox), decode(workspace)))
            }
            (
                Method::Post,
                ["sandboxes", sandbox, "workspaces", workspace, "jobs", job, "cancel"],
            ) => Ok(Self::JobCancel(
                decode(sandbox),
                decode(workspace),
                decode(job),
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
            (Method::Post, ["network", "validate"]) => Ok(Self::NetworkValidate),
            (Method::Post, ["network", "lists"]) => Ok(Self::NetworkListCreate),
            (Method::Post, ["network", "lists", "refresh"]) => Ok(Self::NetworkListRefresh),
            (Method::Get, ["network", "lists"]) => Ok(Self::NetworkListCatalog),
            (Method::Get, ["network", "lists", name]) => Ok(Self::NetworkListShow(decode(name))),
            (Method::Post, ["network", "lists", name, "versions"]) => {
                Ok(Self::NetworkListVersion(decode(name)))
            }
            (Method::Post, ["network", "lists", name, "entries"]) => {
                Ok(Self::NetworkListEntries(decode(name)))
            }
            (Method::Post, ["network", "lists", name, "channels"]) => {
                Ok(Self::NetworkListChannel(decode(name)))
            }
            (Method::Delete, ["network", "lists", name]) => {
                Ok(Self::NetworkListDelete(decode(name)))
            }
            (Method::Delete, ["network", "lists", name, "versions", version]) => Ok(
                Self::NetworkListDeleteVersion(decode(name), decode(version)),
            ),
            (Method::Get, ["network", "lists", name, "diff"]) => {
                Ok(Self::NetworkListDiff(decode(name)))
            }
            (Method::Post, ["network", "lists", name, "rollback"]) => {
                Ok(Self::NetworkListRollback(decode(name)))
            }
            (Method::Get, ["network", "feeds"]) => Ok(Self::NetworkFeedCatalog),
            (Method::Post, ["network", "feeds"]) => Ok(Self::NetworkFeedSet),
            (Method::Get, ["network", "presets"]) => Ok(Self::NetworkPresetCatalog),
            (Method::Get, ["network", "presets", name]) => {
                Ok(Self::NetworkPresetShow(decode(name)))
            }
            (Method::Post, ["network", "block"]) => Ok(Self::NetworkBlock),
            (Method::Get, ["network", "ca"]) => Ok(Self::NetworkCaShow),
            (Method::Post, ["network", "ca"]) => Ok(Self::NetworkCaInit),
            (Method::Post, ["network", "ca", "rotate"]) => Ok(Self::NetworkCaRotate),
            (Method::Get, ["network", "ca", "status"]) => Ok(Self::NetworkCaStatus),
            (Method::Post, ["network", "ca", "attach"]) => Ok(Self::NetworkCaAttach),
            (Method::Post, ["network", "ca", "detach"]) => Ok(Self::NetworkCaDetach),
            (Method::Get, ["network", "stats"]) => Ok(Self::NetworkStats),
            (Method::Get, ["network", "layers", "system"]) => Ok(Self::NetworkSystemLayerShow),
            (Method::Put, ["network", "layers", "system"]) => Ok(Self::NetworkSystemLayerSet),
            (Method::Delete, ["network", "layers", "system"]) => Ok(Self::NetworkSystemLayerClear),
            (Method::Get, ["network", "layers", "project"]) => Ok(Self::NetworkProjectLayerShow),
            (Method::Put, ["network", "layers", "project"]) => Ok(Self::NetworkProjectLayerSet),
            (Method::Delete, ["network", "layers", "project"]) => {
                Ok(Self::NetworkProjectLayerClear)
            }
            (Method::Get, ["network", "learn"]) => Ok(Self::NetworkLearnShow),
            (Method::Get, ["network", "learn", "generate"]) => Ok(Self::NetworkLearnGenerate),
            (Method::Get, ["network", "profiles"]) => Ok(Self::NetworkProfileCatalog),
            (Method::Get, ["network", "profiles", name]) => {
                Ok(Self::NetworkProfileShow(decode(name)))
            }
            (Method::Put, ["network", "profiles", name]) => {
                Ok(Self::NetworkProfileWrite(decode(name)))
            }
            (Method::Delete, ["network", "profiles", name]) => {
                Ok(Self::NetworkProfileDelete(decode(name)))
            }
            (Method::Post, ["network", "explain"]) => Ok(Self::NetworkExplain),
            (Method::Get, ["network", "log"]) => Ok(Self::NetworkLog),
            (Method::Get, ["network", "log", "stream"]) => Ok(Self::NetworkLogStream),
            (Method::Get, ["network", "report"]) => Ok(Self::NetworkReport),
            (Method::Get, ["network", "summary"]) => Ok(Self::NetworkSummary),
            (Method::Post, ["up"]) => Ok(Self::Up),
            (Method::Post, ["down"]) => Ok(Self::Down),
            (Method::Post, ["doctor"]) => Ok(Self::Doctor),
            _ => Err(not_found(path)),
        }
    }

    pub(super) fn policy_action(&self) -> &'static str {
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
            Self::Project(_) | Self::ProjectUsage(_) => "project.get",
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
            Self::Sandbox(_) | Self::SandboxWait(_) | Self::SandboxStats(_) => "sandbox.status",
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

    pub(super) fn target(&self) -> Target {
        match self {
            Self::Sandboxes
            | Self::CreateSandbox
            | Self::Sandbox(_)
            | Self::SandboxStats(_)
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

    pub(super) fn sandbox(&self) -> Option<&str> {
        match self {
            Self::Sandbox(sandbox)
            | Self::SandboxStats(sandbox)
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

    pub(super) fn workspace(&self) -> Option<&str> {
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
    pub(super) fn detail_target(&self, body: &serde_json::Value) -> Option<String> {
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

    pub(super) fn is_mutating(&self) -> bool {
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

    /// Mutations that may run in the background after a 202 response.
    ///
    /// Streams and leases need the request connection, and cancellation needs
    /// to reach an operation that is already running, so those stay synchronous.
    pub(super) fn supports_async(&self) -> bool {
        self.is_mutating()
            && !matches!(
                self,
                Self::AcquireLease
                    | Self::ExecStream(_, _)
                    | Self::CancelOperation(_)
                    | Self::SnapshotImportStream(_, _)
            )
    }

    pub(super) fn operation_kind(&self) -> &'static str {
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
            },
            Self::Up => "up",
            Self::Down => "down",
            Self::Doctor => "daemon.doctor",
        }
    }
}

fn decode(raw: &str) -> String {
    raw.replace("%20", " ").replace("%2F", "/")
}

fn parse_pid(raw: &str) -> Result<u32, ApiError> {
    raw.parse().map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid process id {raw}"),
        )
    })
}

fn sandbox_action(raw: &str) -> Result<SandboxAction, ApiError> {
    match raw {
        "start" => Ok(SandboxAction::Start),
        "stop" => Ok(SandboxAction::Stop),
        "pause" => Ok(SandboxAction::Pause),
        "resume" => Ok(SandboxAction::Resume),
        "resize" => Ok(SandboxAction::Resize),
        "update" => Ok(SandboxAction::Update),
        "remove" => Ok(SandboxAction::Remove),
        "exec-setup" => Ok(SandboxAction::ExecSetup),
        _ => Err(not_found(raw)),
    }
}

fn workspace_action(raw: &str) -> Result<WorkspaceAction, ApiError> {
    match raw {
        "start" => Ok(WorkspaceAction::Start),
        "stop" => Ok(WorkspaceAction::Stop),
        "pause" => Ok(WorkspaceAction::Pause),
        "resume" => Ok(WorkspaceAction::Resume),
        "resize" => Ok(WorkspaceAction::Resize),
        "clone" => Ok(WorkspaceAction::Clone),
        "update" => Ok(WorkspaceAction::Update),
        "exec" => Ok(WorkspaceAction::Exec),
        "cp" => Ok(WorkspaceAction::Cp),
        "ports" => Ok(WorkspaceAction::PortPublish),
        "logs" => Ok(WorkspaceAction::Logs),
        "keep" => Ok(WorkspaceAction::Keep),
        "remove" => Ok(WorkspaceAction::Remove),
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
