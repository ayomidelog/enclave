use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;

use enclave_protocol::capabilities::{DaemonInfo, HostInfo};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, Capabilities, ErrorCode};
use serde_json::{json, Map, Value};

use crate::daemon::dispatch;
use crate::daemon::services::DaemonServices;
use crate::daemon::DaemonConfig;
use crate::protocol;

use super::error::{self, Context, Target};
use super::routes::{Route, SandboxAction, WorkspaceAction};
use super::{ensure, operations};

pub(super) struct Env<'a> {
    pub(super) config: &'a DaemonConfig,
    pub(super) shutdown: &'a Arc<AtomicBool>,
    pub(super) services: &'a DaemonServices,
    pub(super) stream: Option<&'a std::os::unix::net::UnixStream>,
    pub(super) peer_uid: u32,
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
        if matches!(
            action,
            "sandbox.stop" | "sandbox.destroy" | "workspace.stop" | "workspace.destroy"
        ) {
            // Leases store canonical ids (see lease acquire); the selectors
            // here are caller spellings. Resolve both to ids and check both
            // forms so a lease taken by name or by id blocks either way.
            let (sandbox_id, workspace_id) = resolve_lease_ids(self.config, sandbox, workspace);
            if let Some(wait_ms) = params.get("wait_for_leases_ms").and_then(Value::as_u64) {
                let project = crate::project::current();
                self.services.lease_manager.wait_until_free(
                    &project,
                    sandbox_id.as_deref().or(sandbox),
                    workspace_id.as_deref().or(workspace),
                    Duration::from_millis(wait_ms),
                );
            }
            let lease = self
                .services
                .lease_manager
                .blocking_lease(
                    sandbox_id.as_deref().or(sandbox),
                    workspace_id.as_deref().or(workspace),
                )
                .or_else(|| {
                    self.services
                        .lease_manager
                        .blocking_lease(sandbox, workspace)
                });
            if let Some(lease) = lease {
                return Err(ApiError::new(
                    ErrorCode::SandboxBusy,
                    format!(
                        "{} is held by lease {} ({})",
                        workspace.unwrap_or(sandbox.unwrap_or("target")),
                        lease.lease_id,
                        lease.holder
                    ),
                )
                .with_details(json!({
                    "lease_id": lease.lease_id,
                    "holder": lease.holder,
                    "sandbox": sandbox,
                    "workspace": workspace,
                }))
                .with_hint(
                    "release the lease, wait for it to expire, or pass wait_for_leases_ms",
                ));
            }
        }
        let request = protocol::Request {
            action: action.to_string(),
            params,
            project: Some(crate::project::current()),
        };
        dispatch::dispatch(
            request,
            self.config,
            self.shutdown,
            self.services,
            self.stream,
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

mod actions;
mod audit;
mod daemon;
mod exec;
mod fleet;
mod health;
mod info;
mod leases;
mod lifecycle;
mod maintenance;
mod network;
mod ops;
mod plugins;
mod policy;
mod processes;
mod projects;
mod sandboxes;
mod streams;
mod templates;
mod wait;
mod workspaces;
mod ws_network;

use actions::{sandbox_action, workspace_action};
use exec::exec_result;
use health::{draining, draining_error, health_report};
use info::daemon_info;
use lifecycle::{daemon_stop, drain};
use wait::{wait_ready, wait_sandbox, wait_workspace};

pub(super) use exec::check_exec_cwd;

pub(super) fn execute(
    route: &Route,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    match route {
        r @ (Route::DaemonInfo
        | Route::Drain
        | Route::DaemonStop
        | Route::LogLevel
        | Route::Stats
        | Route::Metrics
        | Route::AuditExport
        | Route::Health
        | Route::StartupReport
        | Route::WaitReady
        | Route::HealthLive
        | Route::HealthReady
        | Route::DetailedHealth
        | Route::Preflight
        | Route::Doctor) => daemon::execute(r, request, body, env),
        r @ (Route::ExecStream(_, _)
        | Route::FileStream(_, _)
        | Route::FileUploadStream(_, _)
        | Route::LogStream(_, _)
        | Route::StatsStream(_, _)
        | Route::WorkspaceNetworkLogStream(_, _)
        | Route::NetworkLogStream
        | Route::SnapshotArchiveStream(_, _, _)
        | Route::SnapshotImportStream(_, _)
        | Route::Events) => streams::execute(r, request, body, env),
        r @ (Route::Leases
        | Route::AcquireLease
        | Route::Lease(_)
        | Route::ReleaseLease(_)
        | Route::RenewLease(_)) => leases::execute(r, request, body, env),
        r @ (Route::Plugins
        | Route::PluginInstall
        | Route::Plugin(_)
        | Route::PluginEnable(_)
        | Route::PluginDisable(_)
        | Route::PluginLogs(_)
        | Route::PluginConfig(_)
        | Route::PluginConfigSet(_)
        | Route::PluginKeys
        | Route::PluginKey(_)) => plugins::execute(r, request, body, env),
        r @ (Route::Projects
        | Route::CreateProject
        | Route::Project(_)
        | Route::ProjectShutdown
        | Route::ProjectRemove(_)
        | Route::ProjectRole(_, _)
        | Route::ProjectUsage(_)
        | Route::ProjectUsageHistory(_)
        | Route::ProjectCeilingGet(_)
        | Route::ProjectCeilingSet(_)
        | Route::Up
        | Route::Down) => projects::execute(r, request, body, env),
        r @ (Route::Templates
        | Route::Template(_, _)
        | Route::BuildTemplate
        | Route::BuildTemplateFile
        | Route::InstantiateTemplate(_, _)
        | Route::RemoveTemplate(_, _)
        | Route::TemplateExport(_, _)
        | Route::TemplateImport
        | Route::TemplateFetch
        | Route::SandboxTemplateList
        | Route::SandboxTemplateBuild
        | Route::SandboxTemplateRemove(_)) => templates::execute(r, request, body, env),
        r @ (Route::PolicyGet
        | Route::PolicyAllow
        | Route::PolicyDeny
        | Route::PolicyClear
        | Route::PolicySetDefault) => policy::execute(r, request, body, env),
        r @ (Route::RegistryRepair | Route::SandboxWipe | Route::WorkspaceWipe) => {
            maintenance::execute(r, request, body, env)
        }
        r @ (Route::ProcessesAll | Route::WorkspacesAll | Route::StartMany) => {
            fleet::execute(r, request, body, env)
        }
        r @ (Route::Audit | Route::AuditVerify) => audit::execute(r, request, body, env),
        r @ (Route::Operations
        | Route::Operation(_)
        | Route::OperationLogs(_)
        | Route::OperationWait(_)
        | Route::CancelOperation(_)) => ops::execute(r, request, body, env),
        r @ (Route::Sandboxes
        | Route::CreateSandbox
        | Route::SandboxStats(_)
        | Route::SandboxServices(_)
        | Route::MeshLinks(_)
        | Route::MeshLinkCreate(_)
        | Route::MeshLinkDelete(_)
        | Route::SandboxWait(_)
        | Route::Sandbox(_)
        | Route::EnsureSandbox(_)
        | Route::DeleteSandbox(_)
        | Route::SandboxAction(_, _)
        | Route::Workspaces(_)) => sandboxes::execute(r, request, body, env),
        r @ (Route::CreateWorkspace(_)
        | Route::Workspace(_, _)
        | Route::EnsureWorkspace(_, _)
        | Route::DeleteWorkspace(_, _)
        | Route::WorkspaceAction(_, _, _)
        | Route::SnapshotVerify(_, _, _)
        | Route::WorkspaceRuntime(_, _)
        | Route::SnapshotDiff(_, _)) => workspaces::execute(r, request, body, env),
        r @ (Route::Processes(_, _)
        | Route::Process(_, _, _)
        | Route::ProcessKillAll(_, _)
        | Route::ProcessSignal(_, _, _)
        | Route::ProcessKill(_, _, _)
        | Route::Jobs(_, _)
        | Route::JobCancel(_, _, _)) => processes::execute(r, request, body, env),
        r @ (Route::WorkspaceNetworkGet(_, _)
        | Route::WorkspaceNetworkSet(_, _)
        | Route::WorkspaceNetworkSummary(_, _)
        | Route::WorkspaceNetworkLog(_, _)
        | Route::WorkspaceNetworkMonitor(_, _)
        | Route::WorkspaceNetworkRulesAdd(_, _)
        | Route::WorkspaceNetworkRuleRemove(_, _, _)
        | Route::WorkspaceNetworkMode(_, _)
        | Route::WorkspaceNetworkValidate(_, _)
        | Route::WorkspaceNetworkExplain(_, _)
        | Route::WorkspaceNetworkProfileSave(_, _, _)
        | Route::WorkspaceNetworkProfileUse(_, _, _)) => ws_network::execute(r, request, body, env),
        r @ (Route::NetworkValidate
        | Route::NetworkListCreate
        | Route::NetworkListRefresh
        | Route::NetworkListCatalog
        | Route::NetworkListShow(_)
        | Route::NetworkListVersion(_)
        | Route::NetworkListEntries(_)
        | Route::NetworkListChannel(_)
        | Route::NetworkListDelete(_)
        | Route::NetworkListDeleteVersion(_, _)
        | Route::NetworkListDiff(_)
        | Route::NetworkListRollback(_)
        | Route::NetworkFeedCatalog
        | Route::NetworkFeedSet
        | Route::NetworkPresetCatalog
        | Route::NetworkPresetShow(_)
        | Route::NetworkBlock
        | Route::NetworkCaShow
        | Route::NetworkCaStatus
        | Route::NetworkCaInit
        | Route::NetworkCaRotate
        | Route::NetworkCaAttach
        | Route::NetworkCaDetach
        | Route::NetworkStats
        | Route::NetworkSystemLayerShow
        | Route::NetworkSystemLayerSet
        | Route::NetworkSystemLayerClear
        | Route::NetworkProjectLayerShow
        | Route::NetworkProjectLayerSet
        | Route::NetworkProjectLayerClear
        | Route::NetworkExplain
        | Route::NetworkLog
        | Route::NetworkLearnShow
        | Route::NetworkLearnGenerate
        | Route::NetworkProfileCatalog
        | Route::NetworkProfileShow(_)
        | Route::NetworkProfileWrite(_)
        | Route::NetworkProfileDelete(_)
        | Route::NetworkSummary
        | Route::NetworkReport) => network::execute(r, request, body, env),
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

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}

/// Resolve sandbox/workspace selectors to registry ids for lease checks.
/// Either side resolves independently; unresolvable selectors stay as given.
fn resolve_lease_ids(
    config: &DaemonConfig,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> (Option<String>, Option<String>) {
    if sandbox.is_none() && workspace.is_none() {
        return (None, None);
    }
    let resolved = crate::registry::with_registry(&config.state_dir, |registry| {
        let mut resolved_sandbox: Option<String> = None;
        if let Some(selector) = sandbox {
            if let Ok(id) = crate::sandbox::resolve_sandbox_id(registry, selector) {
                resolved_sandbox = Some(id);
            }
        }
        let mut resolved_workspace: Option<String> = None;
        if let Some(selector) = workspace {
            let sandbox_filter = resolved_sandbox
                .clone()
                .or_else(|| sandbox.map(str::to_string));
            let current_project = crate::project::current();
            let found = registry
                .sandboxes
                .iter()
                .filter(|(sandbox_id, entry)| {
                    crate::project::sandbox_project(&entry.metadata) == current_project
                        && sandbox_filter
                            .as_deref()
                            .is_none_or(|selected| selected == sandbox_id.as_str())
                })
                .find_map(|(sandbox_id, entry)| {
                    entry
                        .workspaces
                        .values()
                        .find(|candidate| candidate.id == selector || candidate.name == selector)
                        .map(|candidate| (sandbox_id.clone(), candidate.id.clone()))
                });
            if let Some((sandbox_id, workspace_id)) = found {
                if resolved_sandbox.is_none() && sandbox.is_none() {
                    resolved_sandbox = Some(sandbox_id);
                }
                resolved_workspace = Some(workspace_id);
            }
        }
        Ok((resolved_sandbox, resolved_workspace))
    });
    resolved.unwrap_or_default()
}
