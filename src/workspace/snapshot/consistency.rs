//! Crash- and application-consistent snapshot points.
//!
//! Copying a running workspace's tree without quiescing it can tear reads, so
//! snapshots freeze the workspace's cgroup around the copy. The guard thaws on
//! drop, which covers errors and cancellation as well as success. With quiesce
//! requested, the workspace's own `/home/.enclave/quiesce` hook runs first so
//! applications can flush before the freeze. Stopped workspaces skip both:
//! nothing runs in them to quiesce or freeze.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use crate::sandbox::cgroup::{runtime_cgroup_path, set_cgroup_frozen, wait_cgroup_frozen};
use crate::workspace::{WorkspaceMetadata, WorkspaceStatus};

const QUIESCE_HOOK: &str = "/home/.enclave/quiesce";

pub(crate) struct FreezeGuard {
    cgroup: Option<PathBuf>,
}

impl FreezeGuard {
    pub(crate) fn for_workspace(workspace: &WorkspaceMetadata) -> Result<Self> {
        if !matches!(workspace.status, WorkspaceStatus::Running) {
            return Ok(Self { cgroup: None });
        }
        let Some(pid) = workspace.runtime_pid else {
            return Ok(Self { cgroup: None });
        };
        let Some(cgroup) = runtime_cgroup_path(pid)? else {
            return Ok(Self { cgroup: None });
        };
        if !set_cgroup_frozen(&cgroup, true)? {
            tracing::warn!(
                "workspace cgroup {} has no freezer; snapshotting unfrozen",
                cgroup.display()
            );
            return Ok(Self { cgroup: None });
        }
        if !wait_cgroup_frozen(&cgroup, true)? {
            tracing::warn!(
                "workspace cgroup {} did not freeze in time; snapshotting anyway",
                cgroup.display()
            );
        }
        Ok(Self {
            cgroup: Some(cgroup),
        })
    }
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        if let Some(cgroup) = &self.cgroup {
            let _ = set_cgroup_frozen(cgroup, false);
        }
    }
}

pub(crate) fn run_quiesce_hook(
    state_dir: &std::path::Path,
    workspace: &WorkspaceMetadata,
) -> Result<()> {
    if !matches!(workspace.status, WorkspaceStatus::Running) || workspace.runtime_pid.is_none() {
        return Ok(());
    }
    crate::operation::check_cancelled()?;
    let result = crate::workspace::exec_workspace_command(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        "/home",
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "if [ ! -x {QUIESCE_HOOK} ]; then echo QUIESCE_MISSING; exit 99; fi; exec {QUIESCE_HOOK}"
            ),
        ],
    )
    .context("failed to run the quiesce hook")?;
    crate::operation::check_cancelled()?;
    match result.exit_code {
        0 => Ok(()),
        99 => bail!("--quiesce needs an executable {QUIESCE_HOOK} in the workspace"),
        code => bail!("quiesce hook exited with {code}: {}", result.stderr.trim()),
    }
}
