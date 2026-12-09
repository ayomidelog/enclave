use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::network::publish::PortPublisher;
use crate::policy;
use crate::registry;
use crate::sandbox::{self, BootstrapMethod, DEFAULT_DEBIAN_MIRROR, DEFAULT_DEBIAN_SUITE};
use crate::workspace;

use super::DaemonConfig;

mod action;
mod daemon_handlers;
mod lease_scope;
mod network_handlers;
pub(super) mod params;
mod plugin_handlers;
mod policy_handlers;
mod ports;
mod sandbox_exec_setup;
mod sandbox_handlers;
mod snapshots;
mod template_handlers;
mod transition;
mod workspace_definition;
mod workspace_handlers;

use action::Action;

use daemon_handlers::{
    dispatch_audit_list, dispatch_audit_verify, dispatch_daemon_doctor,
    dispatch_daemon_doctor_repair, dispatch_daemon_health, dispatch_init, dispatch_network_log,
    dispatch_network_summary, dispatch_shutdown,
};
use network_handlers::{
    dispatch_network_block, dispatch_network_ca_attach, dispatch_network_ca_detach,
    dispatch_network_ca_init, dispatch_network_ca_rotate, dispatch_network_feeds_set,
    dispatch_network_lists_rollback,
};
use params::{
    parse_cleanup_mode, parse_optional_bool_field, parse_optional_disk_bytes,
    parse_optional_memory_bytes, parse_sandbox_limits_create, parse_sandbox_limits_update,
    parse_string_array, parse_workspace_limits_create, parse_workspace_limits_update,
    require_param_str,
};
use policy_handlers::{
    dispatch_policy_clear, dispatch_policy_get, dispatch_policy_rule, dispatch_policy_set_default,
    dispatch_registry_repair,
};
use ports::{
    dispatch_workspace_port_list, dispatch_workspace_port_publish,
    dispatch_workspace_port_unpublish,
};
use sandbox_exec_setup::dispatch_sandbox_exec_setup;
use sandbox_handlers::{
    dispatch_sandbox_create, dispatch_sandbox_destroy, dispatch_sandbox_list,
    dispatch_sandbox_pause, dispatch_sandbox_remove, dispatch_sandbox_resize,
    dispatch_sandbox_resume, dispatch_sandbox_start, dispatch_sandbox_status,
    dispatch_sandbox_stop, dispatch_sandbox_template_build, dispatch_sandbox_template_list,
    dispatch_sandbox_template_remove, dispatch_sandbox_update, dispatch_sandbox_wipe,
};
use snapshots::{
    dispatch_workspace_restore, dispatch_workspace_snapshot, dispatch_workspace_snapshot_delete,
    dispatch_workspace_snapshot_diff, dispatch_workspace_snapshot_export,
    dispatch_workspace_snapshot_gc, dispatch_workspace_snapshot_import,
    dispatch_workspace_snapshot_verify,
};
use template_handlers::{
    dispatch_template_build, dispatch_template_build_file, dispatch_template_export,
    dispatch_template_fetch, dispatch_template_get, dispatch_template_import,
    dispatch_template_instantiate, dispatch_template_list, dispatch_template_remove,
};
use transition::{sandbox_state_before, with_transition, workspace_state_before, ABSENT};
use workspace_definition::{
    ensure_workspace_ports_started, parse_published_ports,
    update_workspace_definition_with_runtime, workspace_port_statuses,
    WorkspaceDefinitionUpdateRequest,
};
#[cfg(test)]
use workspace_handlers::existing_workspace_update;
use workspace_handlers::{
    dispatch_workspace_clone, dispatch_workspace_command_begin, dispatch_workspace_command_end,
    dispatch_workspace_cp, dispatch_workspace_create, dispatch_workspace_exec,
    dispatch_workspace_exec_cancel, dispatch_workspace_jobs_list, dispatch_workspace_list,
    dispatch_workspace_logs, dispatch_workspace_network_explain, dispatch_workspace_network_get,
    dispatch_workspace_network_log, dispatch_workspace_network_mode,
    dispatch_workspace_network_monitor, dispatch_workspace_network_profile_save,
    dispatch_workspace_network_profile_use, dispatch_workspace_network_rule_remove,
    dispatch_workspace_network_rules_add, dispatch_workspace_network_set,
    dispatch_workspace_network_summary, dispatch_workspace_network_validate,
    dispatch_workspace_resize, dispatch_workspace_start_many, dispatch_workspace_target,
    dispatch_workspace_update, dispatch_workspace_wipe,
};

/// Route one request to the handler for its action.
///
/// The handlers live in the module for the area a request acts on, so this is only
/// the routing table: the action, the lease it needs, and the one call that
/// answers it.
pub(crate) fn dispatch(
    request: crate::protocol::Request,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &crate::daemon::services::DaemonServices,
    client_stream: Option<&UnixStream>,
) -> Result<Value> {
    let _project = crate::project::ProjectScope::enter(request.project.as_deref());
    let action = Action::parse(&request.action)?;
    super::project_scope::ensure_action_allowed(
        &config.state_dir,
        &services.projects,
        &request.action,
        &request.params,
    )?;
    let port_publisher = &services.port_publisher;
    // Serialize the requests that touch the same resources. Read-only and
    // per-command requests take no lease, so they keep answering while a
    // lifecycle operation runs.
    let _lease = match lease_scope::scope_for(&config.state_dir, action, &request.params)? {
        Some(scope) => Some(services.leases.acquire(scope)?),
        None => None,
    };
    match action {
        Action::Ping => Ok(json!({"status": "pong"})),
        Action::DaemonHealth => dispatch_daemon_health(config, services),
        Action::NetworkLog => dispatch_network_log(&request.params, config),
        Action::NetworkSummary => dispatch_network_summary(&request.params, config),
        Action::AuditList => dispatch_audit_list(&request.params, services),
        Action::AuditVerify => dispatch_audit_verify(services),
        Action::PluginList => Ok(serde_json::to_value(crate::plugin::list(
            &config.state_dir,
        )?)?),
        Action::PluginInstall => plugin_handlers::install(&request.params, config),
        Action::PluginEnable => plugin_handlers::set_enabled(&request.params, config, true),
        Action::PluginDisable => plugin_handlers::set_enabled(&request.params, config, false),
        Action::PluginLogs => plugin_handlers::logs(&request.params, config),
        Action::PluginConfig => plugin_handlers::config_dispatch(&request.params, config),
        Action::PluginPermissions => plugin_handlers::permissions(&request.params, config),
        Action::PluginKeyList => Ok(serde_json::to_value(crate::plugin::list_keys(
            &config.state_dir,
        )?)?),
        Action::PluginKeyRemove => plugin_handlers::remove_key(&request.params, config),
        Action::DaemonDoctor => dispatch_daemon_doctor(config, port_publisher, services),
        Action::DaemonDoctorRepair => dispatch_daemon_doctor_repair(config, services),
        Action::Init => dispatch_init(config),
        Action::SandboxCreate => dispatch_sandbox_create(&request.params, config),
        Action::SandboxUpdate => dispatch_sandbox_update(&request.params, config),
        Action::SandboxResize => dispatch_sandbox_resize(&request.params, config),
        Action::SandboxStart => dispatch_sandbox_start(&request.params, config),
        Action::SandboxStop => dispatch_sandbox_stop(&request.params, config, port_publisher),
        Action::SandboxPause => dispatch_sandbox_pause(&request.params, config, port_publisher),
        Action::SandboxResume => dispatch_sandbox_resume(&request.params, config, port_publisher),
        Action::SandboxStatus => dispatch_sandbox_status(&request.params, config),
        Action::SandboxDestroy => dispatch_sandbox_destroy(&request.params, config, port_publisher),
        Action::SandboxWipe => {
            dispatch_sandbox_wipe(&request.params, config, port_publisher, &services.projects)
        }
        Action::SandboxList => dispatch_sandbox_list(config),
        Action::SandboxRemove => dispatch_sandbox_remove(&request.params, config),
        Action::SandboxExecSetup => dispatch_sandbox_exec_setup(&request.params, config),
        Action::SandboxTemplateBuild => dispatch_sandbox_template_build(&request.params, config),
        Action::SandboxTemplateList => dispatch_sandbox_template_list(config),
        Action::SandboxTemplateRemove => dispatch_sandbox_template_remove(&request.params, config),
        Action::ProcessList => {
            let entries = workspace::list_process_status(&config.state_dir)?;
            Ok(serde_json::to_value(entries)?)
        }
        Action::WorkspaceCreate => {
            dispatch_workspace_create(&request.params, config, port_publisher)
        }
        Action::WorkspaceClone => dispatch_workspace_clone(&request.params, config),
        Action::WorkspaceStart => {
            dispatch_workspace_target(&request.params, config, "start", port_publisher, services)
        }
        Action::WorkspaceStartMany => {
            dispatch_workspace_start_many(&request.params, config, port_publisher, services)
        }
        Action::WorkspaceStop => {
            dispatch_workspace_target(&request.params, config, "stop", port_publisher, services)
        }
        Action::WorkspacePause => {
            dispatch_workspace_target(&request.params, config, "pause", port_publisher, services)
        }
        Action::WorkspaceResume => {
            dispatch_workspace_target(&request.params, config, "resume", port_publisher, services)
        }
        Action::WorkspaceDestroy => {
            dispatch_workspace_target(&request.params, config, "destroy", port_publisher, services)
        }
        Action::WorkspaceWipe => dispatch_workspace_wipe(&request.params, config, port_publisher),
        Action::WorkspaceStatus => {
            dispatch_workspace_target(&request.params, config, "status", port_publisher, services)
        }
        Action::WorkspaceStats => {
            dispatch_workspace_target(&request.params, config, "stats", port_publisher, services)
        }
        Action::WorkspaceStatsList => {
            let stats = workspace::list_running_workspace_stats(
                &config.state_dir,
                &services.activity,
                services.policy.idle_stop_after_secs,
            )?;
            Ok(serde_json::to_value(stats)?)
        }
        Action::WorkspaceList => {
            dispatch_workspace_list(&request.params, config, &services.lease_manager)
        }
        Action::WorkspaceRemove => {
            dispatch_workspace_target(&request.params, config, "remove", port_publisher, services)
        }
        Action::WorkspaceUpdate => {
            dispatch_workspace_update(&request.params, config, port_publisher)
        }
        Action::WorkspaceNetworkGet => dispatch_workspace_network_get(&request.params, config),
        Action::WorkspaceNetworkSet => dispatch_workspace_network_set(&request.params, config),
        Action::WorkspaceNetworkSummary => {
            dispatch_workspace_network_summary(&request.params, config)
        }
        Action::WorkspaceNetworkLog => dispatch_workspace_network_log(&request.params, config),
        Action::WorkspaceNetworkMonitor => {
            dispatch_workspace_network_monitor(&request.params, config)
        }
        Action::WorkspaceNetworkRulesAdd => {
            dispatch_workspace_network_rules_add(&request.params, config)
        }
        Action::WorkspaceNetworkRuleRemove => {
            dispatch_workspace_network_rule_remove(&request.params, config)
        }
        Action::WorkspaceNetworkMode => dispatch_workspace_network_mode(&request.params, config),
        Action::WorkspaceNetworkValidate => {
            dispatch_workspace_network_validate(&request.params, config)
        }
        Action::WorkspaceNetworkExplain => {
            dispatch_workspace_network_explain(&request.params, config)
        }
        Action::WorkspaceNetworkProfileSave => {
            dispatch_workspace_network_profile_save(&request.params, config)
        }
        Action::WorkspaceNetworkProfileUse => {
            dispatch_workspace_network_profile_use(&request.params, config)
        }
        Action::WorkspaceResize => {
            dispatch_workspace_resize(&request.params, config, port_publisher)
        }
        Action::WorkspaceExec => {
            dispatch_workspace_exec(&request.params, config, services, client_stream)
        }
        Action::WorkspaceExecCancel => dispatch_workspace_exec_cancel(&request.params, config),
        Action::WorkspaceCommandBegin => {
            dispatch_workspace_command_begin(&request.params, config, services)
        }
        Action::WorkspaceCommandEnd => dispatch_workspace_command_end(&request.params, services),
        Action::WorkspaceJobsList => {
            dispatch_workspace_jobs_list(&request.params, config, services)
        }
        Action::WorkspaceCp => {
            dispatch_workspace_cp(&request.params, config, services, client_stream)
        }
        Action::WorkspacePortPublish => {
            dispatch_workspace_port_publish(&request.params, config, port_publisher, services)
        }
        Action::WorkspacePortUnpublish => {
            dispatch_workspace_port_unpublish(&request.params, config, port_publisher, services)
        }
        Action::WorkspacePortList => {
            dispatch_workspace_port_list(&request.params, config, port_publisher)
        }
        Action::WorkspaceRuntime => {
            dispatch_workspace_target(&request.params, config, "runtime", port_publisher, services)
        }
        Action::WorkspaceLogs => dispatch_workspace_logs(&request.params, config),
        Action::WorkspaceSnapshot => dispatch_workspace_snapshot(&request.params, config),
        Action::WorkspaceSnapshotList => dispatch_workspace_target(
            &request.params,
            config,
            "snapshot_list",
            port_publisher,
            services,
        ),
        Action::WorkspaceRestore => dispatch_workspace_restore(&request.params, config),
        Action::WorkspaceSnapshotGc => dispatch_workspace_snapshot_gc(&request.params, config),
        Action::WorkspaceSnapshotDelete => {
            dispatch_workspace_snapshot_delete(&request.params, config)
        }
        Action::WorkspaceSnapshotVerify => {
            dispatch_workspace_snapshot_verify(&request.params, config)
        }
        Action::WorkspaceSnapshotDiff => dispatch_workspace_snapshot_diff(&request.params, config),
        Action::WorkspaceSnapshotExport => {
            dispatch_workspace_snapshot_export(&request.params, config)
        }
        Action::WorkspaceSnapshotImport => {
            dispatch_workspace_snapshot_import(&request.params, config)
        }
        Action::TemplateBuild => dispatch_template_build(&request.params, config),
        Action::TemplateBuildFile => dispatch_template_build_file(&request.params, config),
        Action::TemplateList => dispatch_template_list(&request.params, config),
        Action::TemplateGet => dispatch_template_get(&request.params, config),
        Action::TemplateInstantiate => dispatch_template_instantiate(&request.params, config),
        Action::TemplateRemove => dispatch_template_remove(&request.params, config),
        Action::TemplateExport => dispatch_template_export(&request.params, config),
        Action::NetworkFeedsSet => dispatch_network_feeds_set(&request.params, config),
        Action::NetworkListsRollback => dispatch_network_lists_rollback(&request.params, config),
        Action::NetworkBlock => dispatch_network_block(&request.params, config),
        Action::NetworkCaInit => dispatch_network_ca_init(&request.params, config),
        Action::NetworkCaRotate => dispatch_network_ca_rotate(&request.params, config),
        Action::NetworkCaAttach => dispatch_network_ca_attach(&request.params, config),
        Action::NetworkCaDetach => dispatch_network_ca_detach(&request.params, config),
        Action::TemplateImport => dispatch_template_import(&request.params, config),
        Action::TemplateFetch => dispatch_template_fetch(&request.params, config),
        Action::RegistryRepair => dispatch_registry_repair(&request.params, config),
        Action::PolicyGet => dispatch_policy_get(config),
        Action::PolicySetDefault => dispatch_policy_set_default(&request.params, config),
        Action::PolicyAllow => dispatch_policy_rule(&request.params, config, true),
        Action::PolicyDeny => dispatch_policy_rule(&request.params, config, false),
        Action::PolicyClear => dispatch_policy_clear(&request.params, config),
        Action::Shutdown => dispatch_shutdown(shutdown),
    }
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/dispatch.rs"]
mod tests;
