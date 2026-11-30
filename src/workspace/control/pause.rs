use super::*;

fn freeze_workspace_runtime(
    sandbox_id: &str,
    workspace_id: &str,
    workspace_name: &str,
    frozen: bool,
) -> Result<()> {
    let cgroup = crate::workspace::workspace_cgroup_path(sandbox_id, workspace_id);
    if !crate::sandbox::cgroup::set_cgroup_frozen(&cgroup, frozen)? {
        bail!(
            "workspace '{}' has no cgroup that supports freezing",
            workspace_name
        );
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
    let (sandbox_id, workspace_id, current) = with_registry(state_dir, |registry| {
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
        Ok((sandbox_id, workspace_id, workspace))
    })?;
    if current.status != WorkspaceStatus::Running {
        let error = anyhow!(
            "workspace '{}' is {}; pause needs it running",
            current.name,
            current.status.as_str()
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let freeze = journal
        .phase("freeze_runtime")
        .and_then(|_| freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, true));
    if let Err(error) = freeze {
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
        if let Err(rollback) =
            freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, false)
        {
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
    let (sandbox_id, workspace_id, current) = with_registry(state_dir, |registry| {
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
        Ok((sandbox_id, workspace_id, workspace))
    })?;
    if current.status != WorkspaceStatus::Paused {
        let error = anyhow!(
            "workspace '{}' is {}; resume needs it paused",
            current.name,
            current.status.as_str()
        );
        let _ = journal.fail(format!("{error:#}"));
        return Err(error);
    }
    let thaw = journal
        .phase("thaw_runtime")
        .and_then(|_| freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, false));
    if let Err(error) = thaw {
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
            freeze_workspace_runtime(&sandbox_id, &workspace_id, &current.name, true)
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
