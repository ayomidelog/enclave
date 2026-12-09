//! The registry transitions a start records.
//!
//! A launch takes tens of milliseconds and can fail partway, so the state it
//! leaves behind has to be readable: Starting before the runtime exists,
//! Running once its identity is committed, and back to Stopped with the partial
//! launch's host resources released when it fails.

use super::super::*;

/// Release the host resources a workspace runtime left behind when it died.
///
/// The registry still describes what the dead runtime owned, so the record is
/// the input: the interface name comes from its address and id, the cgroup from
/// its pid, and the mounts from its storage paths. The teardown is the same one
/// a stop runs, and it verifies itself, so a start that cannot release the old
/// resources fails instead of stacking a second runtime on top of them.
pub(super) fn release_dead_runtime_resources(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
    workspace_snapshot: &WorkspaceMetadata,
) -> Result<()> {
    with_registry_mut(state_dir, |registry| {
        let sandbox = registry
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let latest = sandbox
            .workspaces
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        // The snapshot was taken before any host work started, so the record has
        // to still describe the same runtime. A different one means a competing
        // operation already dealt with it, and this start should be retried
        // against the new state rather than release resources it does not own.
        if latest.runtime_pid != workspace_snapshot.runtime_pid
            || latest.runtime_starttime_ticks != workspace_snapshot.runtime_starttime_ticks
            || latest.assigned_ip != workspace_snapshot.assigned_ip
        {
            bail!(
                "workspace '{}' changed while its dead runtime was being released; retry",
                workspace_id
            );
        }
        set_workspace_stopped(sandbox, workspace_id).map(|_| ())
    })
    .with_context(|| {
        format!(
            "failed to release the resources of the dead runtime of workspace '{}'",
            workspace_id
        )
    })
}

/// Write the workspace's own record of a runtime that has just launched.
///
/// This runs before the registry commit and outside the registry lock, and both
/// halves of that are deliberate.
///
/// The precedence rule is that a lifecycle step writes the per-directory metadata
/// before it commits the registry record, so a crash between the two leaves a
/// record that is ahead of the registry rather than behind it. Writing the file
/// first is therefore the order the rule already asks for.
///
/// The lock is not what protects these files. A start holds the workspace's
/// lifecycle lease for its whole duration, so no other operation can be writing
/// them; the registry lock protects the registry. Writing three files here is six
/// fsyncs, which measured as most of the commit phase on this host, and none of it
/// has any business inside a lock every other lifecycle request has to take.
///
/// The caller still verifies under the lock that the workspace is the one this
/// launch was for. If it is not, the launch rolls back and rewrites this record as
/// stopped, so the file never disagrees with the registry for longer than the
/// rollback takes.
pub(crate) fn persist_started_workspace_runtime(
    workspace: &WorkspaceMetadata,
    started: &WorkspaceRuntimeStart,
) -> Result<WorkspaceMetadata> {
    let mut record = workspace.clone();
    record.status = WorkspaceStatus::Running;
    record.runtime_pid = Some(started.pid);
    record.runtime_starttime_ticks = Some(started.starttime_ticks);
    record.assigned_ip = Some(started.assigned_ip.clone());
    normalize_namespace_ref_paths(&mut record);
    session::write_namespace_ref_values(&record, &started.mount_ns, &started.pid_ns)?;
    persist_workspace_metadata(&record)?;
    Ok(record)
}

/// Record that a workspace runtime launch has begun.
pub(crate) fn mark_workspace_starting(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<String> {
    with_registry_mut(state_dir, |registry| {
        reserve_one_starting(registry, sandbox_id, workspace_id)
    })
}

/// Reserve every target in one registry mutation. Sequential inside the lock,
/// so each reservation sees the ones before it: capacity and address
/// allocation stay exact, and one lock hold plus one save replaces one per
/// target. The per-workspace files go down concurrently under the same hold:
/// they are independent files, and the scope joins before the registry saves,
/// so the crash states match the single path exactly.
pub(crate) fn mark_workspaces_starting(
    state_dir: &std::path::Path,
    targets: &[(&str, &str)],
) -> Vec<Result<String>> {
    let _timer = crate::perf::Timer::new("workspace.start_many.reserve");
    let reserved = with_registry_mut(state_dir, |registry| {
        let mut assigned: Vec<Result<String>> = Vec::with_capacity(targets.len());
        let mut files = Vec::new();
        for (position, (sandbox_id, workspace_id)) in targets.iter().enumerate() {
            match reserve_one_starting_record(registry, sandbox_id, workspace_id) {
                Ok((ip, record)) => {
                    assigned.push(Ok(ip));
                    files.push((position, record));
                }
                Err(error) => assigned.push(Err(error)),
            }
        }
        // A file that fails to persist fails its reservation, like the single
        // path: the registry record below must never describe a workspace
        // whose own file disagrees. The failed record is rolled back in place.
        let file_errors = std::thread::scope(|scope| {
            files
                .iter()
                .map(|(position, record)| {
                    scope.spawn(move || (*position, persist_workspace_metadata(record)))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .filter_map(|(position, result)| result.err().map(|error| (position, error)))
                .collect::<Vec<_>>()
        });
        for (position, error) in file_errors {
            let (sandbox_id, workspace_id) = targets[position];
            if let Some(workspace) = registry
                .sandboxes
                .get_mut(sandbox_id)
                .and_then(|sandbox| sandbox.workspaces.get_mut(workspace_id))
            {
                workspace.status = WorkspaceStatus::Stopped;
                workspace.assigned_ip = None;
            }
            assigned[position] = Err(error);
        }
        Ok(assigned)
    });
    match reserved {
        Ok(results) => results,
        Err(error) => targets
            .iter()
            .map(|_| Err(anyhow!("failed to reserve workspace starts: {error:#}")))
            .collect(),
    }
}

fn reserve_one_starting(
    registry: &mut crate::registry::Registry,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<String> {
    let (ip, record) = reserve_one_starting_record(registry, sandbox_id, workspace_id)?;
    persist_workspace_metadata(&record)?;
    Ok(ip)
}

fn reserve_one_starting_record(
    registry: &mut crate::registry::Registry,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<(String, WorkspaceMetadata)> {
    // Capacity is reserved under the same lock that changes the workspace
    // from Stopped to Starting. Checking it only while resolving the target
    // leaves a window in which parallel starts all observe the same free
    // slot before any of them records that it is taking one.
    ensure_start_capacity(registry, sandbox_id, workspace_id)?;
    let used = collect_all_used_ip_octets(registry);
    let assigned_ip = network::ipam::allocate_ip(&used)?;
    let workspace = registry
        .sandboxes
        .get_mut(sandbox_id)
        .and_then(|sandbox| sandbox.workspaces.get_mut(workspace_id))
        .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
    workspace.status = WorkspaceStatus::Starting;
    workspace.assigned_ip = Some(assigned_ip.clone());
    Ok((assigned_ip, workspace.clone()))
}

/// Refuse a start that would exceed a sandbox or daemon-wide running limit.
///
/// This runs inside the registry mutation, where `Starting` is recorded, so a
/// slot cannot be observed by two concurrent starts. A transitional workspace
/// counts as occupying a slot because its runtime is about to exist.
fn ensure_start_capacity(
    registry: &crate::registry::Registry,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<()> {
    let sandbox = registry
        .sandboxes
        .get(sandbox_id)
        .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
    let occupies_slot = |workspace: &&WorkspaceMetadata| {
        workspace.id != workspace_id
            && matches!(
                workspace.status,
                WorkspaceStatus::Starting | WorkspaceStatus::Running | WorkspaceStatus::Paused
            )
    };
    let running_in_sandbox = sandbox.workspaces.values().filter(occupies_slot).count();
    if let Some(limit) = sandbox.metadata.limits.max_running_workspaces {
        if running_in_sandbox >= limit {
            return Err(crate::error::coded(
                crate::error::ErrorCode::Conflict,
                format!(
                    "sandbox '{}' is at its running-workspace limit ({}); stop a workspace or raise max_running_workspaces",
                    sandbox.metadata.id, limit
                ),
            ));
        }
    }
    if let Some(limit) = crate::workspace::daemon_max_running_workspaces() {
        let running = registry
            .sandboxes
            .values()
            .flat_map(|sandbox| sandbox.workspaces.values())
            .filter(occupies_slot)
            .count();
        if running >= limit {
            return Err(crate::error::coded(
                crate::error::ErrorCode::Conflict,
                format!(
                    "the daemon is at its running-workspace limit ({}); stop a workspace or raise max_running_workspaces",
                    limit
                ),
            ));
        }
    }
    Ok(())
}

/// Roll a failed launch's record back to `Stopped`.
///
/// Record-only on purpose: the post-launch rollback paths
/// (`rollback_uncommitted_start` / `rollback_commit_failed_start`) already
/// tore the host state down before calling this, and the pre-launch
/// failure path (e.g. a foreign interface holding the veth name) must not
/// let a teardown refusal - deleting that foreign interface is exactly
/// what must not happen - strand the record in `Starting`, or no later
/// start could ever be attempted again.
pub(crate) fn mark_workspace_start_failed(
    state_dir: &std::path::Path,
    sandbox_id: &str,
    workspace_id: &str,
) -> Result<()> {
    with_registry_mut(state_dir, |registry| {
        let sandbox = registry
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        mark_workspace_stopped(sandbox, workspace_id).map(|_| ())
    })
}

/// Release every reservation in the list back to `Stopped` in one mutation.
///
/// Record-only: the batch driver calls this when a batch is cancelled after
/// reserving but before launching, so no host resources exist yet and there is
/// nothing to tear down. Best-effort per target: a record a concurrent destroy
/// already removed has nothing to release.
pub(crate) fn reset_workspaces_to_stopped(state_dir: &std::path::Path, targets: &[(&str, &str)]) {
    if targets.is_empty() {
        return;
    }
    let _timer = crate::perf::Timer::new("workspace.start_many.rollback");
    let _ = with_registry_mut(state_dir, |registry| {
        for (sandbox_id, workspace_id) in targets {
            match registry.sandboxes.get_mut(*sandbox_id) {
                Some(sandbox) => {
                    let _ = mark_workspace_stopped(sandbox, workspace_id);
                }
                None => {
                    tracing::warn!(
                        "failed to release the reservation for workspace '{}': sandbox '{}' not found",
                        workspace_id,
                        sandbox_id
                    );
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });
}

/// One launched runtime ready to commit.
pub(crate) struct StartedCommit<'a> {
    pub(crate) sandbox_id: &'a str,
    pub(crate) workspace_id: &'a str,
    pub(crate) prepared: &'a WorkspaceMetadata,
}

/// Commit every launched runtime in one registry mutation, with the same
/// mid-flight guard per target as the single commit.
pub(crate) fn commit_started_workspaces(
    state_dir: &std::path::Path,
    commits: &[StartedCommit<'_>],
) -> Vec<Result<WorkspaceMetadata>> {
    let _timer = crate::perf::Timer::new("workspace.start_many.commit");
    let committed = with_registry_mut(state_dir, |registry| {
        Ok(commits
            .iter()
            .map(|commit| {
                commit_one_started(
                    registry,
                    commit.sandbox_id,
                    commit.workspace_id,
                    commit.prepared,
                )
            })
            .collect::<Vec<_>>())
    });
    match committed {
        Ok(results) => results,
        Err(error) => commits
            .iter()
            .map(|_| Err(anyhow!("failed to commit workspace starts: {error:#}")))
            .collect(),
    }
}

pub(crate) fn commit_one_started(
    registry: &mut crate::registry::Registry,
    sandbox_id: &str,
    workspace_id: &str,
    prepared: &WorkspaceMetadata,
) -> Result<WorkspaceMetadata> {
    let sandbox = registry
        .sandboxes
        .get_mut(sandbox_id)
        .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
    let workspace = sandbox
        .workspaces
        .get_mut(workspace_id)
        .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
    // The reservation recorded the transition before the runtime was launched.
    // Anything else means a competing operation touched the workspace while
    // the launch was in flight, so the runtime identity captured above cannot
    // be trusted as the current one.
    if workspace.status != WorkspaceStatus::Starting {
        bail!(
            "workspace '{}' is {} while a start was in progress; refusing to commit runtime metadata",
            workspace.id,
            workspace.status.as_str()
        );
    }
    workspace.sandbox_rootfs_path = prepared.sandbox_rootfs_path.clone();
    workspace.status = WorkspaceStatus::Running;
    workspace.runtime_pid = prepared.runtime_pid;
    workspace.runtime_starttime_ticks = prepared.runtime_starttime_ticks;
    workspace.assigned_ip = prepared.assigned_ip.clone();
    workspace.namespace_refs = prepared.namespace_refs.clone();
    Ok(workspace.clone())
}
