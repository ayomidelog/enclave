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
            if let Some(wait_ms) = params.get("wait_for_leases_ms").and_then(Value::as_u64) {
                let project = crate::project::current();
                self.services.lease_manager.wait_until_free(
                    &project,
                    sandbox,
                    workspace,
                    Duration::from_millis(wait_ms),
                );
            }
            if let Some(lease) = self
                .services
                .lease_manager
                .blocking_lease(sandbox, workspace)
            {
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
mod exec;
mod health;
mod info;
mod lifecycle;
mod wait;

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
        Route::DaemonInfo => daemon_info(env),
        Route::Drain => drain(env, body),
        Route::DaemonStop => daemon_stop(env),
        Route::LogLevel => {
            let filter = body
                .get("filter")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'filter'"))?;
            crate::logging::set_filter(filter)
                .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
            Ok(json!({ "filter": filter }))
        }
        Route::Stats => super::stats::list(request, env),
        Route::Metrics => Err(error::unsupported("metrics are served by the scrape path")),
        Route::AuditExport => Err(error::unsupported(
            "audit export is served by the raw response path",
        )),
        Route::ExecStream(_, _) => Err(error::unsupported(
            "the exec stream must be handled by the upgrade path",
        )),
        Route::FileStream(_, _) | Route::LogStream(_, _) | Route::StatsStream(_, _) => Err(
            error::unsupported("framed streams must be handled by the upgrade path"),
        ),
        Route::WorkspaceNetworkLogStream(_, _) | Route::NetworkLogStream => Err(
            error::unsupported("framed streams must be handled by the upgrade path"),
        ),
        Route::SnapshotArchiveStream(_, _, _) => Err(error::unsupported(
            "the snapshot archive stream must be handled by the upgrade path",
        )),
        Route::SnapshotImportStream(sandbox, workspace) => {
            super::framed::snapshot_import(request, env.config, sandbox, workspace)
        }
        Route::Health => health_report(env),
        Route::StartupReport => serde_json::to_value(&env.services.startup_report)
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string())),
        Route::WaitReady => wait_ready(request, env),
        Route::HealthLive => Ok(json!({ "status": "pass" })),
        Route::HealthReady => {
            if draining(env) {
                return Err(draining_error());
            }
            env.call(Target::Daemon, None, None, "ping", json!({}))?;
            Ok(json!({ "status": "pass" }))
        }
        Route::DetailedHealth => health_report(env),
        Route::Leases => super::leases::list(env),
        Route::AcquireLease => super::leases::acquire(body, env),
        Route::Lease(id) => super::leases::get(id, env),
        Route::ReleaseLease(id) => super::leases::release(id, env),
        Route::RenewLease(id) => super::leases::renew(id, env),
        Route::Plugins => env.call(Target::Daemon, None, None, "plugin.list", json!({})),
        Route::PluginInstall => {
            let source = body
                .get("source")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "plugin install requires 'source'",
                    )
                })?;
            env.call(
                Target::Daemon,
                None,
                None,
                "plugin.install",
                json!({ "source": source }),
            )
        }
        Route::Plugin(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.permissions",
            json!({ "name": name }),
        ),
        Route::PluginEnable(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.enable",
            json!({ "name": name }),
        ),
        Route::PluginDisable(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.disable",
            json!({ "name": name }),
        ),
        Route::PluginLogs(name) => {
            let tail = request.query_u64("tail").unwrap_or(200);
            env.call(
                Target::Daemon,
                None,
                None,
                "plugin.logs",
                json!({ "name": name, "tail": tail }),
            )
        }
        Route::PluginConfig(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.config.get",
            json!({ "name": name }),
        ),
        Route::PluginConfigSet(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.config.set",
            json!({ "name": name, "config": body }),
        ),
        Route::PluginKeys => env.call(Target::Daemon, None, None, "plugin.key.list", json!({})),
        Route::PluginKey(name) => env.call(
            Target::Daemon,
            None,
            None,
            "plugin.key.remove",
            json!({ "name": name }),
        ),
        Route::Projects => super::projects::list(env),
        Route::CreateProject => super::projects::create(body, env),
        Route::Project(name) => super::projects::get(name, env),
        Route::ProjectShutdown => super::project_shutdown::shutdown(request, body, env),
        Route::ProjectRemove(name) => super::projects::remove(name, env),
        Route::ProjectRole(name, uid) => match request.method {
            enclave_protocol::http::Method::Delete => super::projects::remove_role(name, *uid, env),
            _ => super::projects::set_role(name, *uid, body, env),
        },
        Route::ProjectUsage(name) => super::projects::usage(name, env),
        Route::ProjectCeilingGet(name) => super::projects::get_ceiling(name, env),
        Route::ProjectCeilingSet(name) => super::projects::set_ceiling(name, body, env),
        Route::Templates => {
            let scope = request.query.get("scope").map(String::as_str);
            env.call(
                Target::Daemon,
                None,
                None,
                "template.list",
                json!({ "scope": scope }),
            )
        }
        Route::Template(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.get",
            json!({
                "name": name,
                "version": version,
                "scope": request.query.get("scope").map(String::as_str),
            }),
        ),
        Route::BuildTemplate => {
            let params = body_object(body);
            env.call(
                Target::Daemon,
                None,
                None,
                "template.build",
                Value::Object(params),
            )
        }
        Route::BuildTemplateFile => {
            let template = body
                .get("template")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "template build requires 'template' text",
                    )
                })?;
            let sandbox = body.get("sandbox").and_then(Value::as_str).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    "template build requires 'sandbox'",
                )
            })?;
            env.call(
                Target::Daemon,
                None,
                None,
                "template.build_file",
                json!({
                    "sandbox": sandbox,
                    "template": template,
                    "params": body.get("params").cloned().unwrap_or(Value::Null),
                    "scope": body.get("scope"),
                }),
            )
        }
        Route::InstantiateTemplate(name, version) => env.call(
            Target::Workspace,
            body.get("sandbox").and_then(Value::as_str),
            body.get("workspace").and_then(Value::as_str),
            "template.instantiate",
            json!({
                "sandbox": body.get("sandbox"),
                "name": name,
                "version": version,
                "workspace": body.get("workspace"),
                "scope": body.get("scope"),
            }),
        ),
        Route::RemoveTemplate(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.remove",
            json!({
                "name": name,
                "version": version,
                "scope": request.query.get("scope").map(String::as_str),
            }),
        ),
        Route::TemplateExport(name, version) => env.call(
            Target::Daemon,
            None,
            None,
            "template.export",
            with_identity(body, "name", name, &[("version", version)]),
        ),
        Route::TemplateImport => {
            env.call(Target::Daemon, None, None, "template.import", body.clone())
        }
        Route::TemplateFetch => {
            env.call(Target::Daemon, None, None, "template.fetch", body.clone())
        }
        Route::PolicyGet => env.call(Target::Daemon, None, None, "policy.get", json!({})),
        Route::PolicyAllow => env.call(Target::Daemon, None, None, "policy.allow", body.clone()),
        Route::PolicyDeny => env.call(Target::Daemon, None, None, "policy.deny", body.clone()),
        Route::PolicyClear => env.call(Target::Daemon, None, None, "policy.clear", body.clone()),
        Route::PolicySetDefault => env.call(
            Target::Daemon,
            None,
            None,
            "policy.set_default",
            body.clone(),
        ),
        Route::RegistryRepair => {
            env.call(Target::Daemon, None, None, "registry.repair", body.clone())
        }
        Route::SandboxWipe => env.call(Target::Sandbox, None, None, "sandbox.wipe", body.clone()),
        Route::WorkspaceWipe => env.call(
            Target::Workspace,
            None,
            None,
            "workspace.wipe",
            body.clone(),
        ),
        Route::SandboxTemplateList => env.call(
            Target::Sandbox,
            None,
            None,
            "sandbox.template.list",
            json!({}),
        ),
        Route::SandboxTemplateBuild => env.call(
            Target::Sandbox,
            body.get("sandbox").and_then(Value::as_str),
            None,
            "sandbox.template.build",
            body.clone(),
        ),
        Route::SandboxTemplateRemove(name) => env.call(
            Target::Sandbox,
            None,
            None,
            "sandbox.template.remove",
            json!({ "name": name }),
        ),
        Route::ProcessesAll => env.call(Target::Daemon, None, None, "process.list", json!({})),
        Route::WorkspacesAll => {
            env.call(Target::Workspace, None, None, "workspace.list", json!({}))
        }
        Route::StartMany => env.call(
            Target::Workspace,
            None,
            None,
            "workspace.start_many",
            body.clone(),
        ),
        Route::Audit => {
            let since = request.query_u64("since");
            let actor = request
                .query_u64("actor")
                .map(|value| {
                    u32::try_from(value).map_err(|_| {
                        ApiError::new(
                            ErrorCode::InvalidArgument,
                            "audit actor must be a 32-bit uid",
                        )
                    })
                })
                .transpose()?;
            let entries = env
                .services
                .audit
                .list(
                    since,
                    request.query.get("action").map(String::as_str),
                    actor,
                    request.query.get("operation_id").map(String::as_str),
                    &crate::project::current(),
                )
                .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
            serde_json::to_value(entries).map_err(internal)
        }
        Route::AuditVerify => { env.services.audit.verify(&crate::project::current()) }
            .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))
            .and_then(|report| serde_json::to_value(report).map_err(internal)),
        Route::Preflight => {
            let checks = crate::doctor::preflight(&env.config.state_dir, &env.config.socket_path);
            let ok = !crate::doctor::failed(&checks);
            Ok(json!({ "ok": ok, "checks": checks }))
        }
        Route::Operations => {
            let limit = request.query_u64("limit").unwrap_or(100).clamp(1, 1000) as usize;
            operations::list(
                &env.config.state_dir,
                limit,
                request.query.get("kind").map(String::as_str),
                request.query.get("state").map(String::as_str),
                request.query.get("target").map(String::as_str),
                &crate::project::current(),
            )
        }
        Route::Operation(id) => {
            operations::get(&env.config.state_dir, id, &crate::project::current())
        }
        Route::OperationLogs(id) => {
            operations::logs(&env.config.state_dir, id, &crate::project::current())
        }
        Route::OperationWait(id) => {
            let timeout = request.query_u64("timeout_ms").unwrap_or(30_000);
            let timeout = Duration::from_millis(timeout.clamp(1, 300_000));
            operations::wait(
                &env.config.state_dir,
                id,
                timeout,
                &crate::project::current(),
                &env.services.active_operations,
                env.stream,
            )
        }
        Route::CancelOperation(id) => operations::cancel(
            &env.config.state_dir,
            id,
            &env.services.active_operations,
            &crate::project::current(),
        ),
        Route::Events => Err(error::unsupported(
            "the event stream is not available in this build",
        )),
        Route::Sandboxes => env.call(Target::Sandbox, None, None, "sandbox.list", json!({})),
        Route::CreateSandbox => env.call(
            Target::Sandbox,
            body.get("name").and_then(Value::as_str),
            None,
            "sandbox.create",
            body.clone(),
        ),
        Route::CreateWorkspace(sandbox) => env.call(
            Target::Workspace,
            Some(sandbox),
            body.get("name").and_then(Value::as_str),
            "workspace.create",
            with_identity(body, "sandbox_id", sandbox, &[]),
        ),
        Route::SandboxStats(sandbox) => super::stats::sandbox(env, sandbox),
        Route::SandboxWait(sandbox) => wait_sandbox(sandbox, request, env),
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
            workspace_action(sandbox, workspace, action.clone(), request, body, env)
        }
        Route::Processes(sandbox, workspace) => {
            super::processes::list(request, sandbox, workspace, env)
        }
        Route::Process(sandbox, workspace, pid) => {
            super::processes::get(sandbox, workspace, *pid, env)
        }
        Route::ProcessKillAll(sandbox, workspace) => {
            super::processes::kill_all(sandbox, workspace, body, env)
        }
        Route::ProcessSignal(sandbox, workspace, pid) => {
            super::processes::signal(sandbox, workspace, *pid, body, env)
        }
        Route::ProcessKill(sandbox, workspace, pid) => {
            super::processes::kill(sandbox, workspace, *pid, env)
        }
        Route::Jobs(sandbox, workspace) => super::processes::jobs(sandbox, workspace, env),
        Route::SnapshotVerify(sandbox, workspace, name) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.verify",
            json!({ "sandbox": sandbox, "workspace": workspace, "snapshot": name }),
        ),
        Route::WorkspaceRuntime(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.runtime",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::WorkspaceNetworkGet(sandbox, workspace) => {
            let effective = request
                .query
                .get("effective")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes"));
            let report = request
                .query
                .get("report")
                .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes"));
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.get",
                json!({ "sandbox": sandbox, "workspace": workspace, "effective": effective, "report": report }),
            )
        }
        Route::WorkspaceNetworkSet(sandbox, workspace) => {
            // A new-model document travels as `body.policy` so the legacy
            // `network` field keeps its shape; the dispatch layer branches
            // on the same key.
            if let Some(policy) = body.get("policy") {
                let mut params =
                    json!({ "sandbox": sandbox, "workspace": workspace, "policy": policy });
                if let Some(preset_ref) = body.get("preset_ref") {
                    params["preset_ref"] = preset_ref.clone();
                }
                return env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.set",
                    params,
                );
            }
            if let Some(preset) = body.get("preset") {
                return env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.network.set",
                    json!({ "sandbox": sandbox, "workspace": workspace, "preset": preset }),
                );
            }
            let network = body.get("network").cloned().unwrap_or_else(|| body.clone());
            let mut params =
                json!({ "sandbox": sandbox, "workspace": workspace, "network": network });
            // A preset travels beside the policy document; dropping it would
            // silently apply defaults instead of the named preset.
            if let Some(preset) = body.get("network_preset") {
                params["network_preset"] = preset.clone();
            }
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.set",
                params,
            )
        }
        Route::WorkspaceNetworkSummary(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.summary",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        Route::WorkspaceNetworkLog(sandbox, workspace) => {
            let verdict = request.query.get("verdict").map(String::as_str);
            // `since` aliases `since_seq`: the store is seq-indexed.
            let since_seq = request
                .query
                .get("since_seq")
                .or_else(|| request.query.get("since"))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = request
                .query
                .get("limit")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(100);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.log",
                json!({
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "verdict": verdict,
                    "name": request.query.get("name"),
                    "since_seq": since_seq,
                    "limit": limit,
                }),
            )
        }
        Route::NetworkValidate => super::network::validate(&env.config.state_dir, body),
        Route::NetworkListCreate => super::network::list_create(&env.config.state_dir, body),
        Route::NetworkListRefresh => super::network::list_refresh(&env.config.state_dir, body),
        Route::NetworkListCatalog => super::network::list_catalog(&env.config.state_dir),
        Route::NetworkListShow(name) => super::network::list_show(&env.config.state_dir, name),
        Route::NetworkListVersion(name) => {
            super::network::list_version(&env.config.state_dir, name, body)
        }
        Route::NetworkListEntries(name) => {
            super::network::list_entries(&env.config.state_dir, name, body)
        }
        Route::NetworkListChannel(name) => {
            super::network::list_channel(&env.config.state_dir, name, body)
        }
        Route::NetworkListDelete(name) => super::network::list_delete(&env.config.state_dir, name),
        Route::NetworkListDeleteVersion(name, version) => {
            super::network::list_delete_version(&env.config.state_dir, name, version)
        }
        Route::NetworkListDiff(name) => {
            super::network::list_diff(&env.config.state_dir, name, &request.query)
        }
        Route::NetworkListRollback(name) => env.call(
            Target::Daemon,
            None,
            None,
            "network.lists.rollback",
            json!({
                "list": name,
                "version": body.get("version").cloned().unwrap_or(Value::Null),
                "channel": body.get("channel").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkFeedCatalog => super::network::feed_catalog(&env.config.state_dir),
        Route::NetworkFeedSet => env.call(
            Target::Daemon,
            None,
            None,
            "network.feeds.set",
            json!({
                "list": body.get("list").cloned().unwrap_or(Value::Null),
                "feed": body.get("feed").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkPresetCatalog => Ok(super::network::preset_catalog()),
        Route::NetworkPresetShow(name) => super::network::preset_show(name),
        Route::NetworkBlock => env.call(
            Target::Daemon,
            None,
            None,
            "network.block",
            json!({
                "target": body.get("target").cloned().unwrap_or(Value::Null),
                "reason": body.get("reason").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkCaShow => super::network::ca_show(&env.config.state_dir, &request.query),
        Route::NetworkCaStatus => super::network::ca_status(&env.config.state_dir, &request.query),
        Route::NetworkCaInit => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.init",
            json!({ "project": body.get("project").cloned().unwrap_or(Value::Null) }),
        ),
        Route::NetworkCaRotate => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.rotate",
            json!({ "project": body.get("project").cloned().unwrap_or(Value::Null) }),
        ),
        Route::NetworkCaAttach => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.attach",
            json!({
                "sandbox": body.get("sandbox").cloned().unwrap_or(Value::Null),
                "workspace": body.get("workspace").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkCaDetach => env.call(
            Target::Daemon,
            None,
            None,
            "network.ca.detach",
            json!({
                "sandbox": body.get("sandbox").cloned().unwrap_or(Value::Null),
                "workspace": body.get("workspace").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::NetworkStats => super::network::stats(),
        Route::NetworkSystemLayerShow => super::network::system_layer_show(&env.config.state_dir),
        Route::NetworkSystemLayerSet => {
            super::network::system_layer_set(&env.config.state_dir, body)
        }
        Route::NetworkSystemLayerClear => {
            super::network::system_layer_clear(&env.config.state_dir, body)
        }
        Route::NetworkProjectLayerShow => {
            super::network::project_layer_show(&env.config.state_dir, &request.query)
        }
        Route::NetworkProjectLayerSet => {
            super::network::project_layer_set(&env.config.state_dir, body, &request.query)
        }
        Route::NetworkProjectLayerClear => {
            super::network::project_layer_clear(&env.config.state_dir, &request.query)
        }
        Route::NetworkExplain => super::network::explain(body),
        Route::NetworkLog => super::network::log(&env.config.state_dir, &request.query),
        Route::NetworkLearnShow => {
            super::network::learn_show(&env.config.state_dir, &request.query)
        }
        Route::NetworkLearnGenerate => {
            super::network::learn_generate(&env.config.state_dir, &request.query)
        }
        Route::NetworkProfileCatalog => super::network::profile_catalog(&env.config.state_dir),
        Route::NetworkProfileShow(name) => {
            super::network::profile_show(&env.config.state_dir, name)
        }
        Route::NetworkProfileWrite(name) => {
            super::network::profile_write(&env.config.state_dir, name, body)
        }
        Route::NetworkProfileDelete(name) => {
            super::network::profile_delete(&env.config.state_dir, name)
        }
        Route::NetworkSummary => super::network::summary(&env.config.state_dir, &request.query),
        Route::NetworkReport => super::network::report(&env.config.state_dir, &request.query),
        Route::WorkspaceNetworkMonitor(sandbox, workspace) => {
            // Passed through untouched: a missing `on` must fail, never
            // silently default (especially not to off).
            let on = body.get("on").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.monitor",
                json!({ "sandbox": sandbox, "workspace": workspace, "on": on }),
            )
        }
        Route::WorkspaceNetworkRulesAdd(sandbox, workspace) => {
            let rule = body.get("rule").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.rules.add",
                json!({ "sandbox": sandbox, "workspace": workspace, "rule": rule }),
            )
        }
        Route::WorkspaceNetworkRuleRemove(sandbox, workspace, id) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.rules.remove",
            json!({ "sandbox": sandbox, "workspace": workspace, "rule_id": id }),
        ),
        Route::WorkspaceNetworkMode(sandbox, workspace) => {
            let mode = body.get("mode").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.mode",
                json!({ "sandbox": sandbox, "workspace": workspace, "mode": mode }),
            )
        }
        Route::WorkspaceNetworkValidate(sandbox, workspace) => {
            let policy = body.get("policy").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.validate",
                json!({ "sandbox": sandbox, "workspace": workspace, "policy": policy }),
            )
        }
        Route::WorkspaceNetworkExplain(sandbox, workspace) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.explain",
            json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "target": body.get("target").cloned().unwrap_or(Value::Null),
                "method": body.get("method").cloned().unwrap_or(Value::Null),
                "port": body.get("port").cloned().unwrap_or(Value::Null),
                "ip": body.get("ip").cloned().unwrap_or(Value::Null),
                "tier": body.get("tier").cloned().unwrap_or(Value::Null),
            }),
        ),
        Route::WorkspaceNetworkProfileSave(sandbox, workspace, name) => {
            let policy = body.get("policy").cloned().unwrap_or(Value::Null);
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.network.profile.save",
                json!({ "sandbox": sandbox, "workspace": workspace, "profile": name, "policy": policy }),
            )
        }
        Route::WorkspaceNetworkProfileUse(sandbox, workspace, name) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.network.profile.use",
            json!({ "sandbox": sandbox, "workspace": workspace, "profile": name }),
        ),
        Route::SnapshotDiff(sandbox, workspace) => {
            let from = request
                .query
                .get("a")
                .map(String::as_str)
                .unwrap_or_default();
            let to = request
                .query
                .get("b")
                .map(String::as_str)
                .unwrap_or_default();
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.snapshot.diff",
                json!({ "sandbox": sandbox, "workspace": workspace, "from": from, "to": to }),
            )
        }
        Route::JobCancel(sandbox, workspace, job) => {
            super::processes::cancel_job(sandbox, workspace, job, env)
        }
        Route::Up => super::project::up(body, env),
        Route::Down => super::project::down(body, env),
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
