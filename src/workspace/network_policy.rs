use std::path::Path;

use anyhow::Result;

use crate::network::policy::WorkspaceNetworkPolicy;

pub fn set_workspace_network_policy(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    crate::operation::check_cancelled()?;
    set_workspace_network_policy_committed(state_dir, sandbox_selector, workspace_selector, policy)
}

pub(crate) fn reapply_workspace_network_policy(workspace: &super::WorkspaceMetadata) -> Result<()> {
    let policy = WorkspaceNetworkPolicy::read(Path::new(&workspace.workspace_path))?;
    if let Some(pid) = workspace.runtime_pid {
        policy.apply_replacing(pid)?;
    }
    Ok(())
}

pub(crate) fn set_workspace_network_policy_committed(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    policy.validate()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    policy.write(workspace_path)?;
    if metadata.status.is_running() {
        if let Some(pid) = metadata.runtime_pid {
            policy.apply_replacing(pid)?;
        }
    }
    Ok(())
}
