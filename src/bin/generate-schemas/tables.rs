//! OpenAPI path tables: (path, operationId) pairs by method.

pub(crate) fn gets() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/v1/daemon", "getDaemon"),
        ("/v1/daemon/health", "getDaemonHealth"),
        ("/v1/daemon/startup-report", "getDaemonStartupReport"),
        ("/v1/daemon/wait-ready", "waitDaemonReady"),
        ("/v1/host/preflight", "hostPreflight"),
        ("/v1/health", "healthDetailed"),
        ("/v1/health/live", "healthLive"),
        ("/v1/health/ready", "healthReady"),
        ("/v1/audit", "listAudit"),
        ("/v1/audit/export", "exportAudit"),
        ("/v1/audit/verify", "verifyAudit"),
        ("/v1/leases", "listLeases"),
        ("/v1/leases/{id}", "getLease"),
        ("/v1/templates", "listTemplates"),
        ("/v1/stats", "getDaemonStats"),
        ("/v1/plugins", "listPlugins"),
        ("/v1/plugins/keys", "listPluginKeys"),
        ("/v1/plugins/{name}", "getPlugin"),
        ("/v1/plugins/{name}/logs", "pluginLogs"),
        ("/v1/plugins/{name}/config", "pluginConfig"),
        ("/v1/projects", "listProjects"),
        ("/v1/projects/{name}", "getProject"),
        ("/v1/projects/{name}/usage", "getProjectUsage"),
        (
            "/v1/projects/{name}/usage/history",
            "getProjectUsageHistory",
        ),
        ("/v1/templates/{name}/{version}", "getTemplate"),
        ("/v1/operations", "listOperations"),
        ("/v1/operations/{id}", "getOperation"),
        ("/v1/operations/{id}/logs", "operationLogs"),
        ("/v1/events", "streamEvents"),
        ("/v1/sandboxes", "listSandboxes"),
        ("/v1/sandboxes/{sandbox}", "getSandbox"),
        ("/v1/sandboxes/{sandbox}/stats", "getSandboxStats"),
        ("/v1/sandboxes/{sandbox}/services", "getSandboxServices"),
        ("/v1/sandboxes/{sandbox}/mesh/links", "getMeshLinks"),
        ("/v1/sandboxes/{sandbox}/wait", "waitSandbox"),
        ("/v1/sandboxes/{sandbox}/workspaces", "listWorkspaces"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "getWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/status",
            "getWorkspaceStatus",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stats",
            "getWorkspaceStats",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/wait",
            "waitWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "listPorts",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots",
            "listSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/diff",
            "diffSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/verify",
            "verifySnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes",
            "listProcesses",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}",
            "getProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "getWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/runtime",
            "getWorkspaceRuntime",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/jobs",
            "listJobs",
        ),
        ("/v1/policy", "getPolicy"),
        ("/v1/processes", "listAllProcesses"),
        ("/v1/workspaces", "listAllWorkspaces"),
        ("/v1/sandbox-templates", "listSandboxTemplates"),
        ("/v1/network/ca", "getNetworkCa"),
        ("/v1/network/ca/status", "getNetworkCaStatus"),
        ("/v1/network/feeds", "listNetworkFeeds"),
        ("/v1/network/layers/project", "getProjectLayer"),
        ("/v1/network/layers/system", "getSystemLayer"),
        ("/v1/network/learn", "getNetworkLearn"),
        ("/v1/network/learn/generate", "generateNetworkLearn"),
        ("/v1/network/lists", "listNetworkLists"),
        ("/v1/network/lists/{name}", "getNetworkList"),
        ("/v1/network/lists/{name}/diff", "diffNetworkList"),
        ("/v1/network/log", "getNetworkLog"),
        ("/v1/network/presets", "listNetworkPresets"),
        ("/v1/network/presets/{name}", "getNetworkPreset"),
        ("/v1/network/profiles", "listNetworkProfiles"),
        ("/v1/network/profiles/{name}", "getNetworkProfile"),
        ("/v1/network/report", "getNetworkReport"),
        ("/v1/network/stats", "getNetworkStats"),
        ("/v1/network/summary", "getNetworkSummary"),
        ("/v1/operations/{id}/wait", "waitOperation"),
        ("/v1/projects/{name}/ceiling", "getProjectCeiling"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/log",
            "getWorkspaceNetworkLog",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/summary",
            "getWorkspaceNetworkSummary",
        ),
    ]
}

pub(crate) fn puts() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/v1/projects/{name}/members/{uid}", "setProjectRole"),
        ("/v1/sandboxes/{sandbox}", "ensureSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "ensureWorkspace",
        ),
        ("/v1/policy/default", "setPolicyDefault"),
        ("/v1/network/layers/project", "setProjectLayer"),
        ("/v1/network/layers/system", "setSystemLayer"),
        ("/v1/network/profiles/{name}", "setNetworkProfile"),
        ("/v1/plugins/{name}/config", "setPluginConfig"),
        ("/v1/projects/{name}/ceiling", "setProjectCeiling"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "setWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/profile/{name}",
            "saveWorkspaceNetworkProfile",
        ),
    ]
}

pub(crate) fn deletes() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/v1/projects/{name}", "removeProject"),
        ("/v1/projects/{name}/members/{uid}", "removeProjectRole"),
        ("/v1/sandboxes/{sandbox}", "deleteSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "deleteWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "unpublishPort",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}",
            "deleteSnapshot",
        ),
        ("/v1/leases/{id}", "releaseLease"),
        ("/v1/templates/{name}/{version}", "removeTemplate"),
        ("/v1/plugins/keys/{name}", "removePluginKey"),
        ("/v1/sandbox-templates/{name}", "removeSandboxTemplate"),
        ("/v1/network/layers/project", "clearProjectLayer"),
        ("/v1/network/layers/system", "clearSystemLayer"),
        ("/v1/network/lists/{name}", "deleteNetworkList"),
        (
            "/v1/network/lists/{name}/versions/{version}",
            "deleteNetworkListVersion",
        ),
        ("/v1/network/profiles/{name}", "deleteNetworkProfile"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/rules/{id}",
            "removeWorkspaceNetworkRule",
        ),
        ("/v1/sandboxes/{sandbox}/mesh/links", "deleteMeshLink"),
    ]
}

pub(crate) fn posts() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/v1/projects", "createProject"),
        ("/v1/project/shutdown", "shutdownProject"),
        ("/v1/plugins/install", "installPlugin"),
        ("/v1/plugins/{name}/enable", "enablePlugin"),
        ("/v1/plugins/{name}/disable", "disablePlugin"),
        ("/v1/daemon/drain", "drainDaemon"),
        ("/v1/daemon/stop", "stopDaemon"),
        ("/v1/daemon/log-level", "setLogLevel"),
        ("/v1/doctor", "runDoctor"),
        ("/v1/up", "up"),
        ("/v1/down", "down"),
        ("/v1/sandboxes/{sandbox}/start", "startSandbox"),
        ("/v1/sandboxes/{sandbox}/stop", "stopSandbox"),
        ("/v1/sandboxes/{sandbox}/pause", "pauseSandbox"),
        ("/v1/sandboxes/{sandbox}/resume", "resumeSandbox"),
        ("/v1/sandboxes/{sandbox}/resize", "resizeSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/start",
            "startWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stop",
            "stopWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/pause",
            "pauseWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/resume",
            "resumeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/resize",
            "resizeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/clone",
            "cloneWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "setWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/keep",
            "keepWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec",
            "execWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec/stream",
            "streamWorkspaceExec",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/cp",
            "copyFiles",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "publishPort",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots",
            "createSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/restore",
            "restoreSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}/signal",
            "signalProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}/kill",
            "killProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/kill-all",
            "killAllProcesses",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/jobs/{job}/cancel",
            "cancelJob",
        ),
        ("/v1/leases", "acquireLease"),
        ("/v1/leases/{id}/renew", "renewLease"),
        ("/v1/templates", "buildTemplate"),
        ("/v1/templates/build", "buildTemplateFile"),
        (
            "/v1/templates/{name}/{version}/instantiate",
            "instantiateTemplate",
        ),
        ("/v1/operations/{id}/cancel", "cancelOperation"),
        ("/v1/sandboxes", "createSandbox"),
        ("/v1/sandboxes/{sandbox}/workspaces", "createWorkspace"),
        ("/v1/sandboxes/{sandbox}/mesh/links", "createMeshLink"),
        ("/v1/policy/allow", "allowPolicy"),
        ("/v1/policy/deny", "denyPolicy"),
        ("/v1/policy/clear", "clearPolicy"),
        ("/v1/registry/repair", "repairRegistry"),
        ("/v1/workspaces/wipe", "wipeWorkspaces"),
        ("/v1/workspaces/start-many", "startManyWorkspaces"),
        ("/v1/sandbox-templates", "buildSandboxTemplate"),
        ("/v1/templates/import", "importTemplate"),
        ("/v1/templates/fetch", "fetchTemplate"),
        ("/v1/templates/{name}/{version}/export", "exportTemplate"),
        ("/v1/sandboxes/{sandbox}/remove", "removeSandbox"),
        ("/v1/sandboxes/{sandbox}/exec-setup", "execSandboxSetup"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/remove",
            "removeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/command/begin",
            "beginWorkspaceCommand",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/command/end",
            "endWorkspaceCommand",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec/cancel",
            "cancelWorkspaceExec",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/gc",
            "gcSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/export",
            "exportSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/import",
            "importSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/import-stream",
            "importSnapshotStream",
        ),
        ("/v1/sandboxes/wipe", "wipeSandboxes"),
        ("/v1/network/block", "blockNetworkTarget"),
        ("/v1/network/ca", "initNetworkCa"),
        ("/v1/network/ca/attach", "attachNetworkCa"),
        ("/v1/network/ca/detach", "detachNetworkCa"),
        ("/v1/network/ca/rotate", "rotateNetworkCa"),
        ("/v1/network/explain", "explainNetwork"),
        ("/v1/network/feeds", "setNetworkFeed"),
        ("/v1/network/lists", "createNetworkList"),
        ("/v1/network/lists/refresh", "refreshNetworkLists"),
        ("/v1/network/lists/{name}/channels", "setNetworkListChannel"),
        (
            "/v1/network/lists/{name}/entries",
            "updateNetworkListEntries",
        ),
        ("/v1/network/lists/{name}/rollback", "rollbackNetworkList"),
        (
            "/v1/network/lists/{name}/versions",
            "createNetworkListVersion",
        ),
        ("/v1/network/validate", "validateNetworkPolicy"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/explain",
            "explainWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/mode",
            "setWorkspaceNetworkMode",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/monitor",
            "setWorkspaceNetworkMonitor",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/profile/{name}/use",
            "useWorkspaceNetworkProfile",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/rules",
            "addWorkspaceNetworkRule",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/validate",
            "validateWorkspaceNetwork",
        ),
    ]
}

pub(crate) fn streams() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/files/stream",
            "streamFile",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/logs/stream",
            "streamWorkspaceLogs",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stats/stream",
            "streamWorkspaceStats",
        ),
        ("/v1/network/log/stream", "streamNetworkLog"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/log/stream",
            "streamWorkspaceNetworkLog",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/archive",
            "streamSnapshotArchive",
        ),
    ]
}
