mod activity;
pub mod activity_service;
mod cancel;
mod certificate;
mod clone;
#[cfg(test)]
#[path = "../../tests/src/workspace/concurrency.rs"]
mod concurrency_tests;
mod network_policy;
mod template;
mod template_spec;

#[cfg(test)]
#[path = "../../tests/src/workspace/cancel.rs"]
mod cancel_tests;
mod cleanup;
mod control;
mod cp;
mod create;
mod cwd;
mod exec;
mod inventory;
pub mod jobs;
mod logs;
mod orphans;
mod ports;
pub(crate) mod processes;
pub mod ps;
mod runtime;
mod runtime_limits;
pub mod services;
pub(crate) mod session;
mod snapshot;
mod stats;
mod storage;
mod types;

pub const DEFAULT_WORKSPACE_PATH: &str =
    "/opt/flutter/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The daemon-wide pool remains the hard concurrency bound. A workspace is not
/// limited by default, so commands behave like processes on an ordinary machine:
/// they run until the daemon's exec workers are busy. Operators can set
/// `ENCLAVE_EXEC_PER_WORKSPACE` to a positive number to give one workspace a
/// smaller share. `0`, `unlimited`, or an invalid value select the default.
const MAX_CONCURRENT_COMMANDS_ENV: &str = "ENCLAVE_EXEC_PER_WORKSPACE";
/// Keep a small warm set for sequential work. A pool that scaled with the peak
/// number of concurrent commands would retain one namespace-holding process per
/// command for the rest of the runtime's life.
pub(crate) const IDLE_HELPER_LIMIT: usize = 2;
static MAX_CONCURRENT_COMMANDS_PER_WORKSPACE: std::sync::OnceLock<Option<usize>> =
    std::sync::OnceLock::new();

pub(crate) fn max_concurrent_commands_per_workspace() -> Option<usize> {
    *MAX_CONCURRENT_COMMANDS_PER_WORKSPACE.get_or_init(|| {
        let configured = std::env::var(MAX_CONCURRENT_COMMANDS_ENV).ok();
        parse_max_concurrent_commands(configured.as_deref())
    })
}

fn parse_max_concurrent_commands(raw: Option<&str>) -> Option<usize> {
    let value = raw?.trim();
    if value.is_empty() || value == "0" || value.eq_ignore_ascii_case("unlimited") {
        return None;
    }
    match value.parse::<usize>() {
        Ok(limit) if limit > 0 => Some(limit),
        _ => {
            tracing::warn!(
                "ignoring invalid {MAX_CONCURRENT_COMMANDS_ENV}={value:?}; expected a positive number, 0, or 'unlimited'"
            );
            None
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_max_concurrent_commands_for_test(raw: Option<&str>) -> Option<usize> {
    parse_max_concurrent_commands(raw)
}

/// Process-wide defaults configured by the daemon before it serves requests.
static DEFAULT_WORKSPACE_CPU_PERCENT: std::sync::OnceLock<Option<f64>> = std::sync::OnceLock::new();
static DEFAULT_WORKSPACE_MAX_PROCESSES: std::sync::OnceLock<Option<u64>> =
    std::sync::OnceLock::new();
static MAX_RUNNING_WORKSPACES: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();

pub(crate) fn configure_default_limits(cpu_percent: Option<f64>, max_processes: Option<u64>) {
    let _ = DEFAULT_WORKSPACE_CPU_PERCENT.set(cpu_percent);
    let _ = DEFAULT_WORKSPACE_MAX_PROCESSES.set(max_processes);
}

pub(crate) fn default_workspace_cpu_percent() -> Option<f64> {
    DEFAULT_WORKSPACE_CPU_PERCENT.get().copied().flatten()
}

pub(crate) fn default_workspace_max_processes() -> Option<u64> {
    DEFAULT_WORKSPACE_MAX_PROCESSES.get().copied().flatten()
}

pub(crate) fn configure_max_running_workspaces(limit: Option<usize>) {
    let _ = MAX_RUNNING_WORKSPACES.set(limit);
}

pub(crate) fn daemon_max_running_workspaces() -> Option<usize> {
    MAX_RUNNING_WORKSPACES.get().copied().flatten()
}

pub use crate::network::policy::{EgressAction, EgressRule, PolicyDefault, WorkspaceNetworkPolicy};
pub use crate::network::publish::PortPublisher;
#[cfg(test)]
pub(crate) use cancel::command_marker_dir;
pub use cancel::{cancel_workspace_command, CancelOutcome};
pub(crate) use certificate::{
    verify_workspace_cleanup, verify_workspace_destroyed, WorkspaceCleanupCertificate,
};
pub(crate) use cleanup::retained_summary;
pub(crate) use cleanup::{read_incomplete, record_incomplete, write_incomplete};
pub use cleanup::{recovery_details, CleanupMode, RetainedResource};
pub use clone::{clone_count, clone_workspace, CloneOptions};
pub use network_policy::{
    add_netpolicy_rule, clear_netpolicy_doc, explain_netpolicy_request, network_log,
    network_summary, remove_netpolicy_rule, save_netpolicy_profile, set_netpolicy_doc,
    set_netpolicy_mode, set_workspace_network_policy, use_netpolicy_profile,
    validate_netpolicy_candidate, ExplainRequest, LogFilter,
};
pub(crate) use network_policy::{
    apply_netpolicy_to_target, network_monitor_enabled, reapply_all_documented,
    reapply_all_documented_count, reapply_profile_consumers, reapply_project_documented,
    reapply_workspace_network_policy, set_network_monitor, set_workspace_network_policy_committed,
    template_network_drift, ApplyTarget,
};
pub use snapshot::{
    diff_workspace_snapshots, verify_workspace_snapshot, SnapshotDiffEntry, SnapshotVerification,
};
pub(crate) use template::project_root as template_project_root;
pub use template::{
    build as build_template, build_from_spec, count as count_templates, get as get_template,
    instantiate as instantiate_template, list as list_templates, manifest_digest, read_lockfile,
    remove as remove_template, resolve_template_version, InstantiatedTemplate, LockedBase,
    TemplateLockfile, TemplateManifest, TemplateProvenance, TemplateScope, TemplateWorkspace,
};
pub use template::{export_template, fetch_template, import_template, FetchSource};

/// Resolve a sandbox and workspace selector to the workspace's host directory.
pub(crate) fn resolve_workspace_path(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context as _;
    let workspace = crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .with_context(|| format!("sandbox '{sandbox_id}' not found"))?;
        let workspace_id = control::resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .with_context(|| format!("workspace '{workspace_id}' not found"))?;
        Ok(std::path::PathBuf::from(&workspace.workspace_path))
    })?;
    Ok(workspace)
}
pub use activity::{
    destroy_threshold, idle_for_secs, idle_threshold, is_idle, last_activity, mark_stopped,
    now as activity_now, parse_timestamp, touch as touch_activity, touch_many as touch_activities,
    touch_registry_only as touch_activity_registry_only, ActivityKind,
};
pub use activity_service::{ActivityService, CommandLease};
pub use control::resize_workspace_disk;
pub use control::resize_workspace_memory;
pub(crate) use control::start_workspace_with_security;
pub use control::stop_workspace_with_certificate;
pub(crate) use control::{
    begin_start_journal, commit_started_workspaces, freeze_workspaces_in_sandbox,
    launch_started_runtime, mark_workspace_start_failed, mark_workspaces_starting,
    persist_started_workspace_runtime, reconcile_workspace_runtime_state, record_auto_snapshot_at,
    refresh_live_runtime, release_dead_runtime, reset_workspaces_to_stopped,
    resize_workspace_with_security, resolve_start_target, rollback_commit_failed_start,
    rollback_uncommitted_start, stop_running_workspaces_in_sandbox, update_workspace_definition,
    workspace_runtime_is_active, StartedCommit, WorkspaceDefinitionUpdate, WorkspaceRuntimeStart,
};
pub use control::{
    destroy_all_workspaces, destroy_workspace, destroy_workspace_with_mode, list_workspace_items,
    list_workspaces, pause_workspace, remove_workspace, resume_workspace, start_workspace,
    stop_workspace, workspace_metadata, workspace_status, BatchDestroyReport,
    WorkspaceDestroyReport,
};
pub use cp::copy_workspace_path;
pub(crate) use cp::copy_workspace_path_with_connection;
pub(crate) use cp::CopyOptions;
pub(crate) use create::sandbox_workspace_disk_bytes;
pub(crate) use create::{commit_prepared_creates, prepare_workspace_create_resolved};
pub use create::{create_workspace, create_workspace_with_options, WorkspaceCreateOptions};
pub(crate) use exec::spawn_workspace_command_detached;
pub(crate) use exec::{
    attach_slave, cancel_group, parse_exec_env, parse_exec_secrets, resize_pty, spawn_streaming,
    stream_secrets, RotatingScrubber, StreamInput, StreamingOptions,
};
pub use exec::{
    exec_workspace_command, exec_workspace_command_with_options, WorkspaceExecOptions,
    WorkspaceExecSecret,
};
pub use inventory::{ResourceIdentity, ResourceInventory, ResourceKind};
pub use jobs::{JobMode, JobRecord, JobStatus};
pub use logs::workspace_logs;
pub use orphans::{find_orphan_runtime, OrphanRuntime};
pub use ports::{
    configured_port_statuses, merge_published_port_statuses, validate_published_ports,
    PublishedPortBinding, PublishedPortSpec, PublishedPortState, PublishedPortStatus,
};
pub(crate) use processes::process_group_has_members;
pub use processes::{
    detached_count, job_process_count, list_workspace_processes, WorkspaceProcess,
};
pub use ps::{list_process_status, ProcessEntry};
pub use runtime::workspace_runtime_info;
pub(crate) use runtime_limits::{
    existing_workspace_cgroup_path, sync_sandbox_runtime_limits, sync_workspace_runtime_limits,
    workspace_cgroup_path,
};
pub(crate) use snapshot::{
    copy_dir_recursive, create_workspace_snapshot_unmirrored, temporary_workspace,
    validate_snapshot_name, verify_snapshot_directory,
};
pub use snapshot::{
    count_project_snapshots, create_workspace_snapshot, create_workspace_snapshot_with_options,
    delete_workspace_snapshot, export_workspace_snapshot_archive, gc_workspace_snapshots,
    import_workspace_snapshot_archive, list_workspace_snapshots, restore_workspace_snapshot,
    restore_workspace_snapshot_from, SnapshotOptions, DEFAULT_SNAPSHOT_KEEP,
};
pub use stats::{list_running_workspace_stats, workspace_stats};
pub use template_spec::{
    parse_template_ref, resolve_version, LifecycleSpec, LimitsSpec, SeedSpec, TemplateFile,
    TemplateSpec, WorkspaceSpec,
};
pub use types::{
    ClonedFrom, MissingStats, StatsCollection, TemplateRef, WorkspaceCpResult, WorkspaceExecResult,
    WorkspaceLimits, WorkspaceLimitsUpdate, WorkspaceListItem, WorkspaceLogsResult,
    WorkspaceMetadata, WorkspaceResizeResult, WorkspaceRuntimeInfo, WorkspaceSnapshotArchiveInfo,
    WorkspaceSnapshotInfo, WorkspaceSnapshotPolicy, WorkspaceStatsReport, WorkspaceStatus,
    WorkspaceStatusReport,
};

pub fn session_process_matches(pid: u32, expected_starttime_ticks: Option<u64>) -> bool {
    session::process_matches(pid, expected_starttime_ticks)
}

/// The session module's path and process helpers, for the inventory and its tests.
#[cfg(test)]
pub(crate) use session as session_for_tests;

pub(crate) use cwd::{cwd_reachable_in_runtime, sanitize_workspace_cwd, strict_cwd_effective};
pub(crate) use storage::disk_backend_available;
#[cfg(test)]
pub(crate) use storage::LEGACY_WORKSPACE_TMP_DIR;
pub(crate) use storage::{
    create_workspace_storage, ensure_workspace_storage_ready, ensure_workspace_storage_unmounted,
    ensure_workspace_storage_unmounted_many, reset_workspace_tmp,
    unmount_mounts_at_or_below_excluding, validate_workspace_storage_limits,
    verify_workspace_source, with_workspace_storage_mounted, workspace_disk_image_path,
    workspace_tmp_path, workspace_uses_disk_image, WORKSPACE_TMP_DIR,
};

#[cfg(test)]
#[path = "../../tests/src/workspace/cancellation.rs"]
mod cancellation_tests;
