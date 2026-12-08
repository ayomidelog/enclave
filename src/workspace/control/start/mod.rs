//! Bringing a workspace runtime up.
//!
//! A start is three things: the decision and the bookkeeping that surround it,
//! the launch itself, and the transitions the registry records around the
//! launch. Each is a module so the launch sequence reads as the sequence of host
//! steps it is, and the registry transitions are together in one place.

mod launch;
mod transition;

use super::*;

pub use launch::launch_workspace_runtime;
pub(crate) use transition::{
    commit_one_started, commit_started_workspaces, mark_workspace_start_failed,
    mark_workspace_starting, mark_workspaces_starting, persist_started_workspace_runtime,
    reset_workspaces_to_stopped, StartedCommit,
};

pub fn start_workspace(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<WorkspaceMetadata> {
    start_workspace_with_security(state_dir, sandbox_selector, workspace_selector, None, None)
}

/// Resolve the start target and refuse it if it cannot be started.
///
/// The sandbox has to be running and neither side may be mid-operation: a
/// competing lifecycle request is already changing the same records, and
/// launching a second runtime for a workspace another operation is tearing down
/// is exactly what the transitional states exist to prevent.
mod target;

pub(crate) use target::{refresh_live_runtime, release_dead_runtime, resolve_start_target};

pub fn start_workspace_with_security(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    apparmor_profile: Option<&str>,
    selinux_label: Option<&str>,
) -> Result<WorkspaceMetadata> {
    let resolve = crate::perf::Timer::new("workspace.start.resolve");
    let (sandbox_id, workspace_id, sandbox_snapshot, mut workspace_snapshot) =
        resolve_start_target(state_dir, sandbox_selector, workspace_selector)?;
    drop(resolve);

    // A record that already says `running` is either a live runtime whose
    // namespace references need refreshing, or a dead one whose resources are
    // now unowned. Either way the start is answered without launching.
    if workspace_snapshot.status == WorkspaceStatus::Running {
        if let Some(metadata) = refresh_live_runtime(state_dir, &sandbox_id, &workspace_snapshot)? {
            return Ok(metadata);
        }
        release_dead_runtime(
            state_dir,
            &sandbox_id,
            &workspace_id,
            &mut workspace_snapshot,
        )?;
    }

    let (mut journal, reserved_ip) = begin_start_intent(state_dir, &sandbox_id, &workspace_id)?;
    let started = match launch_started_runtime(
        state_dir,
        &mut journal,
        &sandbox_snapshot,
        &workspace_snapshot,
        apparmor_profile,
        selinux_label,
        &reserved_ip,
        false,
    ) {
        Ok(started) => started,
        Err(error) => {
            let _ = mark_workspace_start_failed(state_dir, &sandbox_id, &workspace_id);
            let _ = journal.fail(format!("{error:#}"));
            return Err(error);
        }
    };

    if let Err(error) = journal.phase("commit_runtime_metadata") {
        // The runtime is already launched but its pid is in no record yet:
        // failing the journal alone would orphan a live session under a
        // Stopped record. Tear it down like the persist failure below.
        return Err(rollback_uncommitted_start(
            state_dir,
            journal,
            &sandbox_snapshot,
            &workspace_snapshot,
            &started,
            error,
        ));
    }
    let commit_timer = crate::perf::Timer::new("workspace.start.commit");
    // The workspace's own files go down first, outside the lock. See the note on
    // this function for why that is the order the precedence rule asks for and why
    // the lifecycle lease is what makes it safe.
    let prepared = match persist_started_workspace_runtime(&workspace_snapshot, &started) {
        Ok(prepared) => prepared,
        Err(error) => {
            drop(commit_timer);
            return Err(rollback_uncommitted_start(
                state_dir,
                journal,
                &sandbox_snapshot,
                &workspace_snapshot,
                &started,
                error,
            ));
        }
    };
    // Only the registry is written under the lock, and only after re-checking that
    // the workspace is still the one this launch was for. The registry half is
    // timed on its own because it is the part that holds the lock: a reader can
    // then see how long the lock was held rather than only how long the whole
    // commit took, and the difference between the two is what the file writes cost.
    let commit = commit_started_workspace(state_dir, &sandbox_id, &workspace_id, &prepared);
    drop(commit_timer);

    match commit {
        Ok(metadata) => finish_started_workspace(state_dir, journal, &sandbox_id, metadata),
        Err(error) => Err(rollback_commit_failed_start(
            state_dir,
            journal,
            &sandbox_snapshot,
            &workspace_snapshot,
            &started,
            error,
        )),
    }
}

/// Remove the workspace directory when the record that described it is gone.
///
/// A launch writes the workspace's own record before it commits, and writing that
/// record creates the directory it goes in. When a concurrent destroy removes the
/// workspace while the launch is in flight, that write puts the directory back
/// after the destroy has already removed it, and the commit is then refused
/// because the record it meant to update no longer exists. What is left is a
/// directory nothing names: the destroy has finished, and this launch has no
/// record to keep it for.
///
/// So the rollback removes it, but only when the workspace really is gone. A
/// workspace still in the registry is left alone, because then the directory is
/// exactly what its record describes, and a registry that cannot be read is
/// treated as "still registered" so that nothing is removed on a guess.
pub(crate) fn sweep_directory_of_unregistered_workspace(
    state_dir: &std::path::Path,
    sandbox: &SandboxMetadata,
    workspace: &WorkspaceMetadata,
) {
    let registered = crate::registry::with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .get(&sandbox.id)
            .is_some_and(|entry| entry.workspaces.contains_key(&workspace.id)))
    });
    match registered {
        Ok(true) => return,
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(
                "workspace '{}': cannot read the registry to decide whether a refused start left a directory behind: {error:#}",
                workspace.id
            );
            return;
        }
    }
    match cleanup::remove_workspace_directory_after_record_removal(sandbox, workspace) {
        Ok(true) => tracing::warn!(
            "workspace '{}': removed the directory a refused start recreated after its record was gone",
            workspace.id
        ),
        Ok(false) => {}
        Err(error) => tracing::warn!(
            "workspace '{}': failed to remove the directory a refused start recreated: {error:#}",
            workspace.id
        ),
    }
}

/// Write both intent records before any host state changes: the journal, which
/// is the audit trail of the operation, and the registry's `Starting`
/// transition with the address reserved for it. They are written together
/// rather than one after the other because they are independent files and the
/// filesystem commits concurrent durable writes in one transaction: two writes
/// that each cost about 9 ms take about 9 ms together, measured on this host.
/// Running them in sequence was the whole of the phase, so this is about
/// 12 ms of every start.
///
/// Neither write is a host side effect, so no ordering between them is load
/// bearing; what matters is that both are on disk before the launch, which the
/// join below establishes. The failure handling is the reason this is written out
/// rather than chained: a journal that fails to be written after the reservation
/// succeeded has to give the reservation back, or the workspace is left `Starting`
/// with no operation that will ever finish it.
fn begin_start_intent(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<(crate::operation::Journal, String)> {
    let intent_timer = crate::perf::Timer::new("workspace.start.intent");
    let journal_operation = crate::operation::current();
    let (journal_result, reserve_result) = std::thread::scope(|scope| {
        let journal = scope.spawn(|| {
            begin_start_journal(
                state_dir,
                sandbox_id,
                workspace_id,
                journal_operation.as_deref(),
            )
        });
        let reserve = scope.spawn(|| mark_workspace_starting(state_dir, sandbox_id, workspace_id));
        (
            journal
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            reserve
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        )
    });
    drop(intent_timer);
    match (journal_result, reserve_result) {
        (Ok(journal), Ok(reserved_ip)) => Ok((journal, reserved_ip)),
        (Ok(journal), Err(error)) => {
            let _ = journal.fail(format!("{error:#}"));
            Err(error)
        }
        (Err(error), reserve) => {
            // The journal is what would have described this start, so a failure to
            // write it is answered by giving the reservation back rather than by
            // leaving a `Starting` record with nothing to finish it.
            if reserve.is_ok() {
                if let Err(rollback) =
                    mark_workspace_start_failed(state_dir, sandbox_id, workspace_id)
                {
                    tracing::warn!(
                        "failed to release the reservation for workspace '{}' after the journal could not be written: {rollback:#}",
                        workspace_id
                    );
                }
            }
            Err(error)
        }
    }
}

/// Open one start's journal. The batch driver opens every item's journal
/// concurrently, then reserves all of them in one registry mutation.
pub(crate) fn begin_start_journal(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
    operation: Option<&str>,
) -> Result<crate::operation::Journal> {
    crate::operation::Journal::begin_for(
        state_dir,
        "workspace.start",
        format!("{sandbox_id}/{workspace_id}"),
        operation,
    )
}

/// Verify the rootfs preconditions and launch the runtime. The reservation is
/// already recorded by this point; the caller gives it back on error.
#[allow(clippy::too_many_arguments)]
pub(crate) fn launch_started_runtime(
    state_dir: &std::path::Path,
    journal: &mut crate::operation::Journal,
    sandbox_snapshot: &SandboxMetadata,
    workspace_snapshot: &WorkspaceMetadata,
    apparmor_profile: Option<&str>,
    selinux_label: Option<&str>,
    reserved_ip: &str,
    skip_anti_spoof: bool,
) -> Result<WorkspaceRuntimeStart> {
    // The session mounts the workspace root overlay on top of the sandbox
    // rootfs, so a sandbox whose rootfs bind is missing would hand the workspace
    // an empty root. The registry already proved the sandbox is `running`, so
    // re-establishing the mount is the repair, and the emptiness check turns a
    // silent wrong-root start into a reported failure.
    journal.phase("verify_sandbox_rootfs")?;
    crate::sandbox::ensure_rootfs_ready_for_workspace(sandbox_snapshot)?;
    journal.check_cancelled()?;
    journal.phase("launch_runtime")?;
    launch_workspace_runtime(
        state_dir,
        sandbox_snapshot,
        workspace_snapshot,
        apparmor_profile,
        selinux_label,
        reserved_ip,
        skip_anti_spoof,
    )
}

/// Commit one launched runtime under the registry lock, refusing when a
/// competing operation touched the workspace mid-launch.
pub(crate) fn commit_started_workspace(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
    prepared: &WorkspaceMetadata,
) -> Result<WorkspaceMetadata> {
    let registry_commit = crate::perf::Timer::new("workspace.start.commit_registry");
    let commit = with_registry_mut(state_dir, |registry| {
        commit_one_started(registry, sandbox_id, workspace_id, prepared)
    });
    drop(registry_commit);
    commit
}

/// Close one committed start: the journal, then the best-effort post-commit
/// steps. Discovery and mesh failures only warn: the start committed.
pub(crate) fn finish_started_workspace(
    state_dir: &std::path::Path,
    journal: crate::operation::Journal,
    sandbox_id: &str,
    metadata: WorkspaceMetadata,
) -> Result<WorkspaceMetadata> {
    {
        let _timer = crate::perf::Timer::new("workspace.start.journal_succeed");
        journal.succeed()?;
    }
    // Discovery is best-effort: a sibling whose hosts file cannot be
    // written must not fail a start that already committed.
    {
        let _timer = crate::perf::Timer::new("workspace.start.services_refresh");
        if let Err(error) =
            crate::workspace::services::refresh_sandbox_services(state_dir, sandbox_id)
        {
            tracing::warn!(
                "failed to refresh service discovery for sandbox '{sandbox_id}': {error:#}"
            );
        }
    }
    // A new endpoint may complete mesh links; a failure leaves the
    // previous enforcement, which is deny by default. The fast path
    // costs one registry read when no links exist anywhere.
    {
        let _timer = crate::perf::Timer::new("workspace.start.mesh_reconcile");
        if let Err(error) = crate::network::mesh::reconcile_if_linked(state_dir) {
            tracing::warn!("failed to reconcile mesh links: {error:#}");
        }
    }
    Ok(metadata)
}

/// Tear down a runtime whose record could not be persisted, and fail its
/// journal. Returns the error with its cause preserved.
pub(crate) fn rollback_uncommitted_start(
    state_dir: &std::path::Path,
    journal: crate::operation::Journal,
    sandbox_snapshot: &SandboxMetadata,
    workspace_snapshot: &WorkspaceMetadata,
    started: &WorkspaceRuntimeStart,
    error: anyhow::Error,
) -> anyhow::Error {
    let _ = session::stop_session(started.pid, Some(started.starttime_ticks));
    let cgroup_cleanup = cleanup::remove_workspace_cgroups(
        sandbox_snapshot,
        &workspace_snapshot.id,
        Some(started.pid),
    );
    let network_report =
        network::teardown_workspace_network(&started.assigned_ip, &workspace_snapshot.id);
    let storage_cleanup = crate::workspace::ensure_workspace_storage_unmounted(workspace_snapshot);
    // Widen like rollback_commit_failed_start: discarding every teardown
    // result here hid incomplete rollbacks behind the persist error.
    let failure =
        if !network_report.is_complete() || cgroup_cleanup.is_err() || storage_cleanup.is_err() {
            error.context(format!(
                "workspace startup rollback incomplete: network={:?}, cgroup={:?}, storage={:?}",
                network_report.failures,
                cgroup_cleanup.err(),
                storage_cleanup.err()
            ))
        } else {
            error
        };
    let _ = mark_workspace_start_failed(state_dir, &sandbox_snapshot.id, &workspace_snapshot.id);
    sweep_directory_of_unregistered_workspace(state_dir, sandbox_snapshot, workspace_snapshot);
    let _ = journal.fail(format!("{failure:#}"));
    failure.context("failed to record the launched workspace runtime")
}

/// Tear down a runtime whose registry commit was refused, and fail its
/// journal. Returns the failure, widened when the rollback was incomplete.
pub(crate) fn rollback_commit_failed_start(
    state_dir: &std::path::Path,
    journal: crate::operation::Journal,
    sandbox_snapshot: &SandboxMetadata,
    workspace_snapshot: &WorkspaceMetadata,
    started: &WorkspaceRuntimeStart,
    error: anyhow::Error,
) -> anyhow::Error {
    let _ = session::stop_session(started.pid, Some(started.starttime_ticks));
    let network_report =
        network::teardown_workspace_network(&started.assigned_ip, &workspace_snapshot.id);
    let cgroup_cleanup = cleanup::remove_workspace_cgroups(
        sandbox_snapshot,
        &workspace_snapshot.id,
        Some(started.pid),
    );
    let storage_cleanup = crate::workspace::ensure_workspace_storage_unmounted(workspace_snapshot);
    let failure =
        if !network_report.is_complete() || cgroup_cleanup.is_err() || storage_cleanup.is_err() {
            error.context(format!(
                "workspace startup rollback incomplete: network={:?}, cgroup={:?}, storage={:?}",
                network_report.failures,
                cgroup_cleanup.err(),
                storage_cleanup.err()
            ))
        } else {
            error
        };
    let _ = mark_workspace_start_failed(state_dir, &sandbox_snapshot.id, &workspace_snapshot.id);
    sweep_directory_of_unregistered_workspace(state_dir, sandbox_snapshot, workspace_snapshot);
    let _ = journal.fail(format!("{failure:#}"));
    failure
}
