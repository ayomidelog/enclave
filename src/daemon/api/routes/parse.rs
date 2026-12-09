use super::*;

impl Route {
    pub(in crate::daemon::api) fn parse(method: Method, path: &str) -> Result<Self, ApiError> {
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
            (Method::Get, ["projects", name, "usage", "history"]) => {
                Ok(Self::ProjectUsageHistory(decode(name)))
            }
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
            (Method::Get, ["sandboxes", sandbox, "services"]) => {
                Ok(Self::SandboxServices(decode(sandbox)))
            }
            (Method::Get, ["sandboxes", sandbox, "mesh", "links"]) => {
                Ok(Self::MeshLinks(decode(sandbox)))
            }
            (Method::Post, ["sandboxes", sandbox, "mesh", "links"]) => {
                Ok(Self::MeshLinkCreate(decode(sandbox)))
            }
            (Method::Delete, ["sandboxes", sandbox, "mesh", "links"]) => {
                Ok(Self::MeshLinkDelete(decode(sandbox)))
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
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "files", "stat"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileStat,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "files", "mkdir"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileMkdir,
                ))
            }
            (Method::Delete, ["sandboxes", sandbox, "workspaces", workspace, "files"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileRemove,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "files", "rename"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileRename,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "files", "copy"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileCopy,
                ))
            }
            (Method::Get, ["sandboxes", sandbox, "workspaces", workspace, "files", "checksum"]) => {
                Ok(Self::WorkspaceAction(
                    decode(sandbox),
                    decode(workspace),
                    WorkspaceAction::FileChecksum,
                ))
            }
            (Method::Post, ["sandboxes", sandbox, "workspaces", workspace, "files", "stream"]) => {
                Ok(Self::FileUploadStream(decode(sandbox), decode(workspace)))
            }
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
