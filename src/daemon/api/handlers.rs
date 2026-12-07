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

fn daemon_info(env: &Env<'_>) -> Result<Value, ApiError> {
    let mut capabilities = Capabilities::core();
    capabilities.cgroup_v2 = crate::doctor::cgroup_v2_available();
    capabilities.quota_images = crate::doctor::disk_backend_available();
    capabilities.idmapped_mounts = crate::doctor::idmapped_mounts_available();
    capabilities.seccomp = true;
    capabilities.events = true;
    if crate::doctor::iptables_available() {
        capabilities.iptables_backend = Some(iptables_backend());
    }
    capabilities.streaming = true;
    capabilities.pty = true;
    capabilities.leases = true;
    capabilities.process_api = true;
    capabilities.templates = true;
    capabilities.network_policy = crate::doctor::iptables_available();
    capabilities.network_fqdn = capabilities.network_policy;
    capabilities.nftables_backend = crate::network::nft::available();
    // The full policy surface needs the nft backend; the legacy path
    // enforces CIDR policy only.
    let full = capabilities.nftables_backend;
    capabilities.network_dns = full;
    capabilities.network_sni = full;
    capabilities.network_url = full;
    capabilities.network_lists = full;
    capabilities.network_learn = full;
    capabilities.network_ingress = full;
    capabilities.network_ipv6 = full;
    capabilities.network_ca = full;
    capabilities.network_explicit_proxy = full;
    capabilities.remote_mtls = env.config.tls.is_some();
    capabilities.health_detailed = true;
    capabilities.audit_chain = true;
    capabilities.clone = true;
    capabilities.clone_reflink = false;
    capabilities.snapshot_diff = true;
    capabilities.projects = true;
    capabilities.plugins = true;
    capabilities.apparmor = env.config.workspace_apparmor_profile.is_some();
    capabilities.selinux = env.config.workspace_selinux_label.is_some();
    let info = DaemonInfo {
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol: enclave_protocol::version::supported_range(),
        capabilities,
        host: HostInfo {
            kernel: kernel_release(),
            distro_agnostic: true,
        },
        uptime_secs: env.services.started_at.elapsed().as_secs(),
        stop_budget_ms: super::super::shutdown::stop_budget().as_millis() as u64,
    };
    serde_json::to_value(info).map_err(internal)
}

fn sandbox_action(
    route: &Route,
    sandbox: &str,
    action: SandboxAction,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let action_name = match action {
        SandboxAction::Start => "sandbox.start",
        SandboxAction::Stop => "sandbox.stop",
        SandboxAction::Pause => "sandbox.pause",
        SandboxAction::Resume => "sandbox.resume",
        SandboxAction::Resize => "sandbox.resize",
        SandboxAction::Update => "sandbox.update",
        SandboxAction::Remove => "sandbox.remove",
        SandboxAction::ExecSetup => "sandbox.exec_setup",
    };
    env.call(
        route.target(),
        Some(sandbox),
        None,
        action_name,
        with_identity(body, "sandbox", sandbox, &[]),
    )
}

fn workspace_action(
    sandbox: &str,
    workspace: &str,
    action: WorkspaceAction,
    request: &HttpRequest,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let identity = [("workspace", workspace)];
    let params = |body: &Value| with_identity(body, "sandbox", sandbox, &identity);
    match action {
        WorkspaceAction::Start => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.start",
            params(body),
        ),
        WorkspaceAction::Stop => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.stop",
            params(body),
        ),
        WorkspaceAction::Pause => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.pause",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        WorkspaceAction::Resume => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resume",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ),
        WorkspaceAction::Resize => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resize",
            params(body),
        ),
        WorkspaceAction::Clone => {
            let names = if let Some(names) = body.get("names").and_then(Value::as_array) {
                if names.is_empty() {
                    return Err(ApiError::new(
                        ErrorCode::InvalidArgument,
                        "clone 'names' must not be empty",
                    ));
                }
                if names.len() > 64 {
                    return Err(ApiError::new(
                        ErrorCode::InvalidArgument,
                        "clone 'names' accepts at most 64 entries",
                    ));
                }
                names
                    .iter()
                    .map(|name| {
                        name.as_str().map(str::to_string).ok_or_else(|| {
                            ApiError::new(
                                ErrorCode::InvalidArgument,
                                "clone 'names' must be strings",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let name = body
                    .get("as")
                    .or_else(|| body.get("name"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ApiError::new(ErrorCode::InvalidArgument, "missing 'as' clone name")
                    })?;
                let count = body
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(1)
                    .clamp(1, 64);
                if count == 1 {
                    vec![name.to_string()]
                } else {
                    (1..=count)
                        .map(|index| format!("{name}-{index}"))
                        .collect::<Vec<_>>()
                }
            };
            let cloned = env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.clone",
                json!({
                    "sandbox": sandbox,
                    "workspace": workspace,
                    "names": names,
                    "from_snapshot": body.get("from_snapshot").cloned(),
                    "quiesce": body.get("quiesce").cloned(),
                    "keep_partial": body.get("keep_partial").cloned(),
                    "limits": body.get("limits").cloned(),
                }),
            )?;
            Ok(json!({ "cloned": cloned }))
        }
        WorkspaceAction::Update | WorkspaceAction::Keep => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.update",
            params(body),
        ),
        WorkspaceAction::Exec => {
            let mut params = params(body);
            if let Some(argv) = body.get("argv") {
                params["command"] = argv.clone();
            } else if let Some(command) = body.get("command").and_then(Value::as_str) {
                params["command"] = json!(["/bin/sh", "-lc", command]);
            }
            let cwd = body
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or("/home")
                .to_string();
            let strict_cwd = body
                .get("strict_cwd")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if strict_cwd {
                check_exec_cwd(&env.config.state_dir, sandbox, workspace, &cwd)?;
            }
            params["cwd"] = Value::String(cwd.clone());
            let started = Instant::now();
            let result = env.call(
                Target::Exec,
                Some(sandbox),
                Some(workspace),
                "workspace.exec",
                params,
            )?;
            exec_result(
                result,
                &cwd,
                started,
                body.get("max_output_bytes").and_then(Value::as_u64),
            )
        }
        WorkspaceAction::Cp => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.cp",
            params(body),
        ),
        WorkspaceAction::Status => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            params(body),
        ),
        WorkspaceAction::Stats => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.stats",
            params(body),
        ),
        WorkspaceAction::Wait => wait_workspace(sandbox, workspace, request, env),
        WorkspaceAction::PortsList => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.list",
            params(body),
        ),
        WorkspaceAction::PortPublish => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.publish",
            params(body),
        ),
        WorkspaceAction::PortUnpublish => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.port.unpublish",
            params(body),
        ),
        WorkspaceAction::Logs => {
            let mut params = params(body);
            for name in ["tail", "offset", "stream_id"] {
                if let Some(value) = request.query.get(name) {
                    params[name] = Value::String(value.clone());
                }
                if let Some(value) = body.get(name) {
                    params[name] = value.clone();
                }
            }
            env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.logs",
                params,
            )
        }
        WorkspaceAction::Snapshots => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.list",
            params(body),
        ),
        WorkspaceAction::SnapshotCreate => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot",
            params(body),
        ),
        WorkspaceAction::SnapshotRestore => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.restore",
            params(body),
        ),
        WorkspaceAction::SnapshotDelete(snapshot) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.delete",
            json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "snapshot": snapshot,
            }),
        ),
        WorkspaceAction::SnapshotGc => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.gc",
            params(body),
        ),
        WorkspaceAction::SnapshotExport(snapshot) => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.export",
            with_identity(
                body,
                "sandbox",
                sandbox,
                &[("workspace", workspace), ("snapshot", snapshot.as_str())],
            ),
        ),
        WorkspaceAction::SnapshotImport => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.snapshot.import",
            params(body),
        ),
        WorkspaceAction::Remove => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.remove",
            params(body),
        ),
        WorkspaceAction::CommandBegin => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.command.begin",
            params(body),
        ),
        WorkspaceAction::CommandEnd => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.command.end",
            params(body),
        ),
        WorkspaceAction::ExecCancel => env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.exec.cancel",
            params(body),
        ),
        WorkspaceAction::Files => super::files::write_file(request, sandbox, workspace, env),
        WorkspaceAction::Ls => super::files::list(request, sandbox, workspace, env),
    }
}

fn exec_result(
    result: Value,
    cwd: &str,
    started: Instant,
    max_output_bytes: Option<u64>,
) -> Result<Value, ApiError> {
    let mut stdout = result
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let mut stderr = result
        .get("stderr")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let mut truncated = false;
    if let Some(limit) = max_output_bytes {
        let limit = limit as usize;
        if stdout.len() > limit {
            stdout.truncate(limit);
            truncated = true;
        }
        if stderr.len() > limit {
            stderr.truncate(limit);
            truncated = true;
        }
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let output = enclave_protocol::ExecOutput {
        exit_code: result.get("exit_code").and_then(Value::as_i64).unwrap_or(0) as i32,
        signal: result
            .get("signal")
            .and_then(Value::as_str)
            .map(str::to_string),
        stdout_base64: engine.encode(stdout),
        stderr_base64: engine.encode(stderr),
        truncated,
        duration_ms: started.elapsed().as_millis() as u64,
        effective_cwd: crate::workspace::sanitize_workspace_cwd(cwd),
        job_id: result
            .get("job_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        mount_ns: result
            .get("mount_ns")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid_ns: result
            .get("pid_ns")
            .and_then(Value::as_str)
            .map(str::to_string),
        background_job_id: result
            .get("background_job_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        status: result
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid: result
            .get("pid")
            .and_then(Value::as_u64)
            .map(|pid| pid as u32),
    };
    serde_json::to_value(output).map_err(internal)
}

fn daemon_stop(env: &Env<'_>) -> Result<Value, ApiError> {
    env.shutdown
        .store(true, std::sync::atomic::Ordering::SeqCst);
    crate::daemon::shutdown::SIGNAL_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::daemon::shutdown::wake_shutdown_wait();
    Ok(json!({ "status": "shutting_down" }))
}

fn drain(env: &Env<'_>, body: &Value) -> Result<Value, ApiError> {
    let timeout_ms = body
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(30_000)
        .clamp(1, 300_000);
    let cancel = body.get("cancel").and_then(Value::as_bool).unwrap_or(false);
    env.services
        .draining
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if cancel {
        for operation in env.services.active_operations.in_flight() {
            env.services.active_operations.request_cancel(&operation.id);
        }
    }
    let remaining = env
        .services
        .active_operations
        .wait_for_drain(Duration::from_millis(timeout_ms));
    Ok(json!({
        "draining": true,
        "timeout_ms": timeout_ms,
        "remaining": remaining
            .iter()
            .map(|operation| operation.describe())
            .collect::<Vec<_>>(),
    }))
}

fn draining(env: &Env<'_>) -> bool {
    env.services
        .draining
        .load(std::sync::atomic::Ordering::SeqCst)
}

fn health_report(env: &Env<'_>) -> Result<Value, ApiError> {
    let draining = draining(env);
    let project = crate::project::current();
    let active = env
        .services
        .active_operations
        .in_flight()
        .into_iter()
        .filter(|operation| {
            project == crate::project::DEFAULT_PROJECT || operation.project == project
        })
        .collect::<Vec<_>>();
    let oldest = active
        .iter()
        .map(crate::daemon::active_operations::ActiveOperation::elapsed)
        .max();
    let wedge_threshold = Duration::from_secs(30 * 60);
    let stalled = oldest.is_some_and(|age| age > wedge_threshold);

    let mut checks = vec![
        json!({ "name": "state_lock", "status": "pass" }),
        json!({
            "name": "socket",
            "status": if env.config.socket_path.exists() { "pass" } else { "fail" }
        }),
        json!({
            "name": "cgroup_v2",
            "status": if crate::doctor::cgroup_v2_available() { "pass" } else { "warn" }
        }),
    ];
    let disk_threshold = 2 * 1024 * 1024 * 1024_u64;
    checks.push(match crate::fsutil::free_bytes(&env.config.state_dir) {
        Ok(free) => json!({
            "name": "disk_space",
            "status": if free < disk_threshold / 4 {
                "fail"
            } else if free < disk_threshold {
                "warn"
            } else {
                "pass"
            },
            "free_bytes": free,
            "threshold_bytes": disk_threshold
        }),
        Err(error) => json!({
            "name": "disk_space",
            "status": "warn",
            "error": format!("{error:#}")
        }),
    });
    checks.push(json!({
        "name": "active_operations",
        "status": "pass",
        "count": active.len()
    }));
    let reconcile_lag = env.services.reconciler.lag_ms();
    let reconcile_due = env
        .services
        .reconciler
        .due(crate::deadlines::reconcile_interval().get());
    checks.push(json!({
        "name": "reconciler",
        "status": if reconcile_due && reconcile_lag.is_some() { "warn" } else { "pass" },
        "lag_ms": reconcile_lag,
        "last_repairs": env.services.reconciler.last_repairs()
    }));
    let controllers = crate::sandbox::cgroup::available_controllers();
    checks.push(json!({
        "name": "cgroup_slice",
        "status": if controllers.is_empty() { "warn" } else { "pass" },
        "controllers": controllers,
    }));
    let depths = crate::metrics::queue_depths();
    let oldest_ms = crate::metrics::queue_oldest_ms();
    let capacities = crate::daemon::workers::queue_capacities();
    let queues = capacities
        .iter()
        .zip(depths.iter())
        .zip(oldest_ms.iter())
        .map(|(((class, capacity), (_, depth)), (_, oldest))| {
            (
                (*class).to_string(),
                json!({ "depth": depth, "capacity": capacity, "oldest_ms": oldest }),
            )
        })
        .collect::<Map<String, Value>>();
    let quiet = crate::deadlines::wedge_quiet().get();
    let pool_stuck = oldest_ms
        .iter()
        .any(|(_, oldest)| oldest.is_some_and(|age| age >= quiet.as_millis() as u64));
    checks.push(json!({
        "name": "worker_pool",
        "status": if pool_stuck { "warn" } else { "pass" },
        "classes": queues.clone(),
    }));
    let last_progress = crate::metrics::last_progress_ms();
    let queued: u64 = depths.iter().map(|(_, depth)| depth).sum();
    let quiet_ms = last_progress.map(|at| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|now| now.as_millis() as u64)
            .unwrap_or(at)
            .saturating_sub(at)
    });
    let wedged = queued > 0 && quiet_ms.is_some_and(|idle| idle >= quiet.as_millis() as u64);
    if wedged {
        tracing::error!(
            queued = queued,
            quiet_ms = quiet_ms.unwrap_or(0),
            "daemon wedged: queued requests with no completions"
        );
        if std::env::var("ENCLAVE_WEDGE_ACTION").as_deref() == Ok("restart") {
            // Graceful: flag the shutdown and wake the accept loop, so
            // the sweeper joins, sockets close, and the supervisor
            // restarts a clean daemon instead of inheriting a corpse.
            tracing::error!("wedge action restart: requesting graceful shutdown");
            crate::daemon::shutdown::SIGNAL_SHUTDOWN
                .store(true, std::sync::atomic::Ordering::SeqCst);
            crate::daemon::shutdown::wake_shutdown_wait();
        }
    }
    let state = if draining {
        "draining"
    } else if wedged {
        "wedged"
    } else if checks.iter().any(|check| check["status"] == "fail") {
        "degraded"
    } else {
        "ready"
    };
    Ok(json!({
        "state": state,
        "checks": checks,
        "queues": queues,
        "active_operations": active
            .iter()
            .map(crate::daemon::active_operations::ActiveOperation::describe)
            .collect::<Vec<_>>(),
        "last_progress_at": last_progress.and_then(|millis| {
            chrono::DateTime::from_timestamp_millis(millis as i64)
                .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }),
        "wedge_detector": {
            "threshold_ms": wedge_threshold.as_millis() as u64,
            "oldest_operation_age_ms": oldest.map(|age| age.as_millis() as u64),
            "stalled": stalled,
            "progress_wedge": wedged,
        },
        "state_dir": env.config.state_dir.to_string_lossy(),
        "socket_path": env.config.socket_path.to_string_lossy(),
    }))
}

fn draining_error() -> ApiError {
    ApiError::new(
        ErrorCode::DaemonDraining,
        "daemon is draining; retry after it restarts",
    )
    .with_retry_after_ms(1000)
}

fn wait_ready(request: &HttpRequest, env: &Env<'_>) -> Result<Value, ApiError> {
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        if draining(env) {
            return Err(draining_error());
        }
        if env
            .call(Target::Daemon, None, None, "ping", json!({}))
            .is_ok()
        {
            return Ok(json!({ "ready": true }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "daemon did not become ready within {} ms",
                    timeout.as_millis()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn check_exec_cwd(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    cwd: &str,
) -> Result<(), ApiError> {
    let effective = crate::workspace::strict_cwd_effective(cwd);
    let reachable = effective.as_deref().is_some_and(|effective| {
        match crate::workspace::workspace_metadata(state_dir, sandbox, workspace) {
            Ok(metadata) => metadata
                .runtime_pid
                .is_none_or(|pid| crate::workspace::cwd_reachable_in_runtime(pid, effective)),
            Err(_) => true,
        }
    });
    if reachable {
        return Ok(());
    }
    let invalid = match effective {
        Some(effective) => ApiError::new(
            ErrorCode::InvalidCwd,
            format!("cwd {cwd} is not reachable in the workspace"),
        )
        .with_details(json!({
            "requested": cwd,
            "effective": effective,
        })),
        None => ApiError::new(
            ErrorCode::InvalidCwd,
            format!("cwd {cwd} is outside the workspace /home view"),
        )
        .with_details(json!({ "requested": cwd, "effective": "/home" })),
    };
    Err(invalid)
}

fn wait_sandbox(sandbox: &str, request: &HttpRequest, env: &Env<'_>) -> Result<Value, ApiError> {
    let condition = request
        .query
        .get("condition")
        .map(String::as_str)
        .unwrap_or("running");
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        let status = match env.call(
            Target::Sandbox,
            Some(sandbox),
            None,
            "sandbox.status",
            json!({ "sandbox": sandbox }),
        ) {
            Ok(status) => status,
            Err(error) if condition == "absent" && error.code == ErrorCode::SandboxNotFound => {
                return Ok(json!({
                    "condition": condition,
                    "satisfied": true,
                    "sandbox": null,
                }));
            }
            Err(error) => return Err(error),
        };
        if condition_matches(&status, condition) {
            return Ok(json!({ "condition": condition, "satisfied": true, "sandbox": status }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "sandbox {sandbox} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "condition": condition,
            })));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_workspace(
    sandbox: &str,
    workspace: &str,
    request: &HttpRequest,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let condition = request
        .query
        .get("condition")
        .map(String::as_str)
        .or_else(|| request.query.get("wait").map(String::as_str))
        .unwrap_or("running");
    let timeout_ms = request.query_u64("timeout_ms").unwrap_or(30_000);
    let timeout = Duration::from_millis(timeout_ms.clamp(1, 300_000));
    let started = Instant::now();
    loop {
        let status = match env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.status",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        ) {
            Ok(status) => status,
            Err(error) if condition == "absent" && error.code == ErrorCode::WorkspaceNotFound => {
                return Ok(json!({
                    "condition": condition,
                    "satisfied": true,
                    "workspace": null,
                }));
            }
            Err(error) => return Err(error),
        };
        if condition_matches(&status, condition) {
            return Ok(json!({ "condition": condition, "satisfied": true, "workspace": status }));
        }
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "workspace {workspace} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "condition": condition,
            })));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn condition_matches(status: &Value, condition: &str) -> bool {
    let state = status
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| status.get("state").and_then(Value::as_str))
        .unwrap_or_default();
    match condition {
        "running" => state == "running",
        "stopped" => state == "stopped",
        _ => state == condition,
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

fn iptables_backend() -> String {
    std::fs::read_link("/etc/alternatives/iptables")
        .ok()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| name.contains("nft") || name.contains("legacy"))
        .map(|name| {
            if name.contains("nft") {
                "nft".to_string()
            } else {
                "legacy".to_string()
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}
