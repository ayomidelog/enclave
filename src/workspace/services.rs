//! Sibling service discovery: stable names for running workspaces.
//!
//! Workspaces that run together need to reach each other without tracking
//! bridge IPs by hand. Every running workspace is therefore reachable from
//! its sandbox siblings as `<workspace>.<sandbox>.enclave`, served from a
//! managed block in each sibling's `/etc/hosts`. A hosts file works in every
//! DNS mode (proxy, monitor, or host passthrough) without touching policy:
//! resolving a name is not traffic, and the connection itself is still
//! policed. Stopped workspaces have no entry, so a name that stops resolving
//! means the service is down, not stale.
//!
//! The block is rewritten whenever sandbox membership changes (start, stop,
//! destroy) and once at daemon startup for adopted runtimes. Anything outside
//! the markers is left alone, so operator edits elsewhere in the file survive.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The DNS suffix for sibling service names.
pub const SERVICE_DOMAIN: &str = "enclave";

const BLOCK_BEGIN: &str = "# enclave-services begin (managed; do not edit)";
const BLOCK_END: &str = "# enclave-services end";

/// The stable name for a workspace inside its sandbox.
pub fn service_name(workspace_name: &str, sandbox_name: &str) -> String {
    format!("{workspace_name}.{sandbox_name}.{SERVICE_DOMAIN}")
}

/// One workspace as a discoverable service.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ServiceEntry {
    pub workspace_id: String,
    pub workspace_name: String,
    pub service_name: String,
    pub status: String,
    pub bridge_ip: Option<String>,
    pub published_ports: Vec<super::ports::PublishedPortSpec>,
}

/// Every workspace in a sandbox with its discovery state.
pub fn list_services(state_dir: &Path, sandbox_id: &str) -> Result<Vec<ServiceEntry>> {
    crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_id)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_id}' not found"))?;
        let mut entries = Vec::new();
        for workspace in sandbox.workspaces.values() {
            entries.push(ServiceEntry {
                workspace_id: workspace.id.clone(),
                workspace_name: workspace.name.clone(),
                service_name: service_name(&workspace.name, &sandbox.metadata.name),
                status: workspace.status.as_str().to_string(),
                bridge_ip: workspace.assigned_ip.clone(),
                published_ports: workspace.published_ports.clone(),
            });
        }
        entries.sort_by(|a, b| a.workspace_name.cmp(&b.workspace_name));
        Ok(entries)
    })
}

/// Rewrite the service block in every running sibling's `/etc/hosts`.
///
/// Each file lists the sandbox's running workspaces and no others. A sibling
/// whose runtime pid no longer matches its record is skipped: writing through
/// `/proc` at a recycled pid would land in a stranger's mount namespace.
pub fn refresh_sandbox_services(state_dir: &Path, sandbox_id: &str) -> Result<()> {
    let siblings = running_siblings(state_dir, sandbox_id)?;
    for sibling in &siblings {
        let hosts = PathBuf::from(format!("/proc/{}/root/etc/hosts", sibling.pid));
        if !super::session::process_matches(sibling.pid, Some(sibling.starttime_ticks)) {
            tracing::warn!(
                "skipping service discovery refresh for workspace {}: runtime pid {} no longer matches",
                sibling.id,
                sibling.pid
            );
            continue;
        }
        if let Err(error) = write_hosts_block(&hosts, &siblings) {
            tracing::warn!(
                "failed to refresh service discovery in {}: {error:#}",
                hosts.display()
            );
        }
    }
    Ok(())
}

/// Refresh every sandbox. Runs once at daemon startup so adopted runtimes do
/// not keep entries for siblings that died while the daemon was down.
pub fn refresh_all_services(state_dir: &Path) -> Result<()> {
    let sandboxes = crate::registry::with_registry(state_dir, |registry| {
        Ok(registry.sandboxes.keys().cloned().collect::<Vec<_>>())
    })?;
    for sandbox_id in sandboxes {
        if let Err(error) = refresh_sandbox_services(state_dir, &sandbox_id) {
            tracing::warn!(
                "failed to refresh service discovery for sandbox {sandbox_id}: {error:#}"
            );
        }
    }
    Ok(())
}

struct Sibling {
    id: String,
    name: String,
    sandbox_name: String,
    ip: String,
    pid: u32,
    starttime_ticks: u64,
}

fn running_siblings(state_dir: &Path, sandbox_id: &str) -> Result<Vec<Sibling>> {
    crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_id)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_id}' not found"))?;
        let mut siblings = Vec::new();
        for workspace in sandbox.workspaces.values() {
            let (Some(ip), Some(pid), Some(starttime_ticks)) = (
                workspace.assigned_ip.clone(),
                workspace.runtime_pid,
                workspace.runtime_starttime_ticks,
            ) else {
                continue;
            };
            if !workspace.status.is_running() {
                continue;
            }
            siblings.push(Sibling {
                id: workspace.id.clone(),
                name: workspace.name.clone(),
                sandbox_name: sandbox.metadata.name.clone(),
                ip,
                pid,
                starttime_ticks,
            });
        }
        siblings.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(siblings)
    })
}

fn write_hosts_block(hosts: &Path, siblings: &[Sibling]) -> Result<()> {
    let existing = std::fs::read_to_string(hosts).unwrap_or_default();
    let mut block = String::from(BLOCK_BEGIN);
    block.push('\n');
    for sibling in siblings {
        block.push_str(&format!(
            "{}\t{}\n",
            sibling.ip,
            service_name(&sibling.name, &sibling.sandbox_name)
        ));
    }
    block.push_str(BLOCK_END);
    block.push('\n');
    let updated = apply_hosts_block(&existing, &block);
    std::fs::write(hosts, updated).with_context(|| format!("failed to write {}", hosts.display()))
}

/// Replace the managed block, preserving everything else in the file. A file
/// without markers gains the block at the end; a torn file with only one
/// marker is repaired by dropping the fragment first.
fn apply_hosts_block(existing: &str, block: &str) -> String {
    let mut kept = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        if line.trim() == BLOCK_BEGIN {
            in_block = true;
            continue;
        }
        if line.trim() == BLOCK_END {
            in_block = false;
            continue;
        }
        if !in_block {
            kept.push(line);
        }
    }
    // A begin without an end swallows the tail above; that tail was block
    // content or nothing, never operator edits past a missing end marker... but
    // an end without a begin is harmless, so only the missing-end case matters.
    // Rebuilding from kept lines is still correct: anything after a lone begin
    // belonged to the block.
    let mut updated = kept.join("\n");
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() {
        updated.push('\n');
    }
    updated.push_str(block);
    updated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_combine_workspace_sandbox_and_domain() {
        assert_eq!(service_name("db", "shop"), "db.shop.enclave");
    }

    #[test]
    fn block_replace_preserves_operator_lines() {
        let existing = "127.0.0.1 localhost\n# enclave-services begin (managed; do not edit)\n10.0.0.2 old.shop.enclave\n# enclave-services end\n10.9.9.9 custom.local\n";
        let updated = apply_hosts_block(existing, "# enclave-services begin (managed; do not edit)\n10.0.0.3 db.shop.enclave\n# enclave-services end\n");
        assert!(updated.contains("127.0.0.1 localhost"));
        assert!(updated.contains("10.9.9.9 custom.local"));
        assert!(updated.contains("10.0.0.3 db.shop.enclave"));
        assert!(!updated.contains("old.shop.enclave"));
        assert_eq!(updated.matches(BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn missing_block_is_appended() {
        let updated = apply_hosts_block(
            "127.0.0.1 localhost\n",
            "# enclave-services begin (managed; do not edit)\n# enclave-services end\n",
        );
        assert!(updated.starts_with("127.0.0.1 localhost\n"));
        assert!(updated.contains(BLOCK_BEGIN));
    }

    #[test]
    fn torn_block_is_repaired() {
        let existing = "127.0.0.1 localhost\n# enclave-services begin (managed; do not edit)\n10.0.0.2 old.shop.enclave\n";
        let updated = apply_hosts_block(
            existing,
            "# enclave-services begin (managed; do not edit)\n# enclave-services end\n",
        );
        assert!(updated.contains("127.0.0.1 localhost"));
        assert!(!updated.contains("old.shop.enclave"));
        assert_eq!(updated.matches(BLOCK_BEGIN).count(), 1);
    }
}
