//! Incomplete cleanups that teardown persisted for the operator.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;

use super::DoctorCheck;

pub(crate) fn check_cleanup_incomplete(state_dir: &Path) -> DoctorCheck {
    let entries = crate::workspace::read_incomplete(state_dir);
    if entries.is_empty() {
        return DoctorCheck::ok("cleanup_incomplete", "no unfinished cleanups recorded");
    }
    let mut detail = format!(
        "{} unfinished cleanup(s); resolve with `enclave doctor --repair`",
        entries.len()
    );
    if let Some(first) = entries.first() {
        detail.push_str(&format!(
            " (newest: {}/{} during {}: {})",
            first.sandbox, first.workspace, first.phase, first.detail
        ));
    }
    DoctorCheck::warn("cleanup_incomplete", &detail)
}

pub(super) fn prune_resolved(state_dir: &Path) -> Result<usize> {
    let entries = crate::workspace::read_incomplete(state_dir);
    if entries.is_empty() {
        return Ok(0);
    }
    let live = match crate::workspace::list_workspaces(state_dir, None) {
        Ok(workspaces) => workspaces
            .into_iter()
            .flat_map(|workspace| {
                [
                    (workspace.sandbox_id.clone(), workspace.id.clone()),
                    (workspace.sandbox_id, workspace.name),
                ]
            })
            .collect::<BTreeSet<_>>(),
        Err(error) => {
            tracing::warn!("cleanup entry prune skipped without a readable registry: {error:#}");
            return Ok(0);
        }
    };
    let kept = entries
        .iter()
        .filter(|entry| live.contains(&(entry.sandbox.clone(), entry.workspace.clone())))
        .cloned()
        .collect::<Vec<_>>();
    let pruned = entries.len() - kept.len();
    if pruned == 0 {
        return Ok(0);
    }
    crate::workspace::write_incomplete(state_dir, &kept)?;
    Ok(pruned)
}
