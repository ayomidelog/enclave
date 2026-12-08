use super::*;

fn freeze_workspace_runtime(
    sandbox_id: &str,
    workspace_id: &str,
    workspace_name: &str,
    runtime_pid: u32,
    frozen: bool,
) -> Result<()> {
    let cgroup = crate::workspace::workspace_cgroup_path(sandbox_id, workspace_id);
    if !cgroup.is_dir() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Unsupported,
            format!(
                "workspace '{}' has no cgroup that supports freezing",
                workspace_name
            ),
        ));
    }
    if !crate::sandbox::cgroup::cgroup_contains_pid(&cgroup, runtime_pid)? {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace '{}' runtime is not in its cgroup; stop or repair it first",
                workspace_name
            ),
        ));
    }
    if !crate::sandbox::cgroup::set_cgroup_frozen(&cgroup, frozen)? {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Unsupported,
            format!(
                "workspace '{}' has no cgroup that supports freezing",
                workspace_name
            ),
        ));
    }
    if !crate::sandbox::cgroup::wait_cgroup_frozen(&cgroup, frozen)? {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Unsupported,
            format!(
                "workspace '{}' did not report {} after the cgroup freeze change",
                workspace_name,
                if frozen { "frozen" } else { "thawed" }
            ),
        ));
    }
    Ok(())
}

pub fn pause_workspace(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<WorkspaceMetadata> {
    let mut journal = crate::operation::Journal::begin(
        state_dir,
        "workspace.pause",
        format!("{sandbox_selector}/{workspace_selector}"),
    )?;
    let (sandbox_id, workspace_id, sandbox_status, current) =
        with_registry(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
            let sandbox = registry
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
            let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
            let workspace = sandbox
                .workspaces
                .get(&workspace_id)
                .cloned()
                .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))?;
            Ok((
                sandbox_id,
                workspace_id,
                sandbox.metadata.status.clone(),
                workspace,
            ))
        })?;
    if sandbox_status != SandboxStatus::Running {
        let error = crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "sandbox '{}' is not running; start it before pausing a workspace",
                sandbox_selector
            ),
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if current.status != WorkspaceStatus::Running {
        let message = if current.status == WorkspaceStatus::Paused {
            format!("workspace '{}' is already paused", current.name)
        } else {
            format!(
                "workspace '{}' is {}; pause needs it running",
                current.name,
                current.status.as_str()
            )
        };
        let error = crate::error::coded(crate::error::ErrorCode::Conflict, message);
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if !crate::workspace::workspace_runtime_is_active(&current) {
        let error = crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace '{}' has no active runtime; stop or repair it first",
                current.name
            ),
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let runtime_pid = current.runtime_pid.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::Conflict,
            "workspace has no runtime pid",
        )
    })?;
    let freeze = journal.phase("freeze_runtime").and_then(|_| {
        freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, runtime_pid, true)
    });
    if let Err(error) = freeze {
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if let Err(error) = journal.check_cancelled() {
        // Cancelled after freezing: thaw back so a cancelled pause does
        // not leave the runtime frozen, like the start/stop paths check.
        if let Err(rollback) = freeze_workspace_runtime(
            &sandbox_id,
            &workspace_id,
            &current.name,
            runtime_pid,
            false,
        ) {
            tracing::error!(
                "failed to thaw workspace '{}' after pause cancellation: {rollback:#}",
                workspace_id
            );
        }
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let commit = with_registry_mut(state_dir, |registry| {
        let workspace = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .and_then(|sandbox| sandbox.workspaces.get_mut(&workspace_id))
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        if workspace.status != WorkspaceStatus::Running {
            bail!(
                "workspace '{}' changed while it was pausing; refusing stale metadata commit",
                workspace.name
            );
        }
        workspace.status = WorkspaceStatus::Paused;
        persist_workspace_metadata(workspace)?;
        Ok(workspace.clone())
    });
    if let Err(error) = commit {
        if let Err(rollback) = freeze_workspace_runtime(
            &sandbox_id,
            &workspace_id,
            &current.name,
            runtime_pid,
            false,
        ) {
            tracing::error!(
                "failed to thaw workspace '{}' after a pause commit failure: {rollback:#}",
                workspace_id
            );
        }
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let result = commit?;
    journal.succeed()?;
    Ok(result)
}

pub fn resume_workspace(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<WorkspaceMetadata> {
    let mut journal = crate::operation::Journal::begin(
        state_dir,
        "workspace.resume",
        format!("{sandbox_selector}/{workspace_selector}"),
    )?;
    let (sandbox_id, workspace_id, sandbox_status, current) =
        with_registry(state_dir, |registry| {
            let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
            let sandbox = registry
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_selector))?;
            let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
            let workspace = sandbox
                .workspaces
                .get(&workspace_id)
                .cloned()
                .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_selector))?;
            Ok((
                sandbox_id,
                workspace_id,
                sandbox.metadata.status.clone(),
                workspace,
            ))
        })?;
    if sandbox_status != SandboxStatus::Running {
        let error = crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "sandbox '{}' is not running; start it before resuming a workspace",
                sandbox_selector
            ),
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if current.status != WorkspaceStatus::Paused {
        let message = if current.status == WorkspaceStatus::Running {
            format!(
                "workspace '{}' is already running; resume needs a paused workspace",
                current.name
            )
        } else {
            format!(
                "workspace '{}' is {}; resume needs it paused",
                current.name,
                current.status.as_str()
            )
        };
        let error = crate::error::coded(crate::error::ErrorCode::Conflict, message);
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if !crate::workspace::workspace_runtime_is_active(&current) {
        let error = crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace '{}' has no active runtime; stop or repair it first",
                current.name
            ),
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let runtime_pid = current.runtime_pid.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::Conflict,
            "workspace has no runtime pid",
        )
    })?;
    let thaw = journal.phase("thaw_runtime").and_then(|_| {
        freeze_workspace_runtime(
            &sandbox_id,
            &workspace_id,
            &current.name,
            runtime_pid,
            false,
        )
    });
    if let Err(error) = thaw {
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if let Err(error) = journal.check_cancelled() {
        if let Err(rollback) =
            freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, runtime_pid, true)
        {
            tracing::error!(
                "failed to re-freeze workspace '{}' after resume cancellation: {rollback:#}",
                workspace_id
            );
        }
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    if let Err(error) = crate::workspace::reapply_workspace_network_policy(&current) {
        if let Err(rollback) =
            freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, runtime_pid, true)
        {
            tracing::error!(
                "failed to re-freeze workspace '{}' after a network policy failure: {rollback:#}",
                workspace_id
            );
        }
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let commit = with_registry_mut(state_dir, |registry| {
        let workspace = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .and_then(|sandbox| sandbox.workspaces.get_mut(&workspace_id))
            .ok_or_else(|| anyhow!("workspace '{}' not found", workspace_id))?;
        if workspace.status != WorkspaceStatus::Paused {
            bail!(
                "workspace '{}' changed while it was resuming; refusing stale metadata commit",
                workspace.name
            );
        }
        workspace.status = WorkspaceStatus::Running;
        persist_workspace_metadata(workspace)?;
        Ok(workspace.clone())
    });
    if let Err(error) = commit {
        if let Err(rollback) =
            freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, runtime_pid, true)
        {
            tracing::error!(
                "failed to re-freeze workspace '{}' after a resume commit failure: {rollback:#}",
                workspace_id
            );
        }
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let result = commit?;
    journal.succeed()?;
    Ok(result)
}
