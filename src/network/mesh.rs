//! Sandbox mesh links: selective workspace-to-workspace traffic.
//!
//! Bridge ports are isolated by default, so workspaces cannot reach each other
//! at all. A mesh link opens one flow: `from_workspace` may open `protocol`
//! connections to `to_workspace` on `port`, with replies allowed back.
//! Everything else between workspaces stays blocked.
//!
//! Enforcement has two halves. The nftables bridge table `enclave-mesh-<id>`
//! (one per daemon state directory, so daemons sharing a host never clobber
//! each other) accepts ARP plus the compiled link flows and drops the rest of
//! the traffic touching this daemon's veths. The veth ports of linked
//! workspaces leave `isolated` mode; every other port keeps it, so a second
//! daemon's ports and unlinked workspaces stay unreachable at L2 even if the
//! nftables backend is unavailable. Links are same-sandbox only: there is no
//! cross-sandbox traffic path.
//!
//! Reconciliation is fail-closed. With links present the table applies before
//! any flag is cleared, so a failed apply leaves every port isolated. With no
//! links the flags restore first and the table is destroyed after, so a failed
//! restore keeps the nftables guard. Rules compile only for running endpoints:
//! a stopped workspace drops out of the table until it runs again, so a reused
//! address never inherits an old flow.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::hostcmd::HostCommand;
use crate::sandbox::MeshLink;

use super::{ipam, nft, veth};

/// Add a mesh link between two workspaces of one sandbox, then re-enforce.
pub fn add_link(
    state_dir: &Path,
    sandbox_selector: &str,
    from_selector: &str,
    to_selector: &str,
    port: u16,
    protocol: &str,
) -> Result<Vec<MeshLink>> {
    require_nft()?;
    let protocol = normalize_protocol(protocol)?;
    if port == 0 {
        bail!("mesh link port must be 1-65535");
    }
    if from_selector == to_selector {
        bail!("mesh link endpoints must differ");
    }
    let links = crate::registry::with_registry_mut(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_id}' not found"))?;
        let from = resolve_workspace_id(sandbox, from_selector)?;
        let to = resolve_workspace_id(sandbox, to_selector)?;
        if from == to {
            bail!("mesh link endpoints must differ");
        }
        let link = MeshLink {
            from_workspace: from,
            to_workspace: to,
            port,
            protocol: protocol.clone(),
        };
        if !sandbox.metadata.mesh_links.contains(&link) {
            sandbox.metadata.mesh_links.push(link);
        }
        // The side file mirrors the registry: boot repair adopts disk state
        // over registry state, so a link missing here would vanish on restart.
        crate::sandbox::persist_sandbox_metadata(&sandbox.metadata)?;
        Ok(sandbox.metadata.mesh_links.clone())
    })?;
    reconcile(state_dir)?;
    Ok(links)
}

/// Remove one mesh link, then re-enforce. Removing nothing is not an error.
pub fn remove_link(
    state_dir: &Path,
    sandbox_selector: &str,
    from_selector: &str,
    to_selector: &str,
    port: u16,
    protocol: &str,
) -> Result<Vec<MeshLink>> {
    require_nft()?;
    let protocol = normalize_protocol(protocol)?;
    let links = crate::registry::with_registry_mut(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_id}' not found"))?;
        let from = resolve_workspace_id(sandbox, from_selector).ok();
        let to = resolve_workspace_id(sandbox, to_selector).ok();
        sandbox.metadata.mesh_links.retain(|link| {
            !(Some(link.from_workspace.as_str()) == from.as_deref()
                && Some(link.to_workspace.as_str()) == to.as_deref()
                && link.port == port
                && link.protocol == protocol)
        });
        crate::sandbox::persist_sandbox_metadata(&sandbox.metadata)?;
        Ok(sandbox.metadata.mesh_links.clone())
    })?;
    reconcile(state_dir)?;
    Ok(links)
}

/// The mesh links of one sandbox.
pub fn list_links(state_dir: &Path, sandbox_selector: &str) -> Result<Vec<MeshLink>> {
    crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_id}' not found"))?;
        Ok(sandbox.metadata.mesh_links.clone())
    })
}

/// Drop every link touching a workspace. Runs when the workspace is destroyed
/// so its id can never match a later namesake; compiling also skips
/// unresolvable endpoints, so a missed prune only costs table space.
pub fn prune_workspace(state_dir: &Path, sandbox_id: &str, workspace_id: &str) -> Result<()> {
    crate::registry::with_registry_mut(state_dir, |registry| {
        if let Some(sandbox) = registry.sandboxes.get_mut(sandbox_id) {
            sandbox.metadata.mesh_links.retain(|link| {
                link.from_workspace != workspace_id && link.to_workspace != workspace_id
            });
            crate::sandbox::persist_sandbox_metadata(&sandbox.metadata)?;
        }
        Ok(())
    })?;
    reconcile(state_dir)
}

/// Whether this process has an enforced mesh table it owns.
///
/// Lets the per-start/per-stop hook skip every subprocess when no links exist
/// anywhere: without links there is nothing to enforce, and the steady state
/// (all ports isolated, no table) is already correct. Set after a successful
/// apply, cleared after a successful destroy.
static MESH_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Reconcile only if links could exist. Hot-path entry for start/stop hooks:
/// one registry read when no sandbox defines any link, versus a dozen host
/// commands for the full pass.
pub fn reconcile_if_linked(state_dir: &Path) -> Result<()> {
    if !nft::available() {
        return Ok(());
    }
    if !has_any_links(state_dir)? && !MESH_ACTIVE.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    reconcile(state_dir)
}

/// Rebuild nftables enforcement and port flags from the registry.
pub fn reconcile(state_dir: &Path) -> Result<()> {
    if !nft::available() {
        // Without nftables there is nothing to enforce with; ports stay
        // isolated, which is the safe state, so this is a no-op.
        return Ok(());
    }
    let desired = desired_state(state_dir)?;
    if desired.flows.is_empty() {
        restore_isolation(&desired.my_veths)?;
        destroy_table(state_dir)?;
        MESH_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
        return Ok(());
    }
    apply_table(state_dir, &desired)?;
    MESH_ACTIVE.store(true, std::sync::atomic::Ordering::Release);
    set_participant_flags(&desired)?;
    Ok(())
}

fn has_any_links(state_dir: &Path) -> Result<bool> {
    crate::registry::with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .any(|sandbox| !sandbox.metadata.mesh_links.is_empty()))
    })
}

/// Destroy this daemon's mesh table, ignoring the case where it never existed.
pub fn destroy_table(state_dir: &Path) -> Result<()> {
    if !nft::available() {
        return Ok(());
    }
    let table = table_name(state_dir);
    let output = HostCommand::new("nft")
        .args(["delete", "table", "bridge", &table])
        .run()
        .context("failed to remove the mesh nftables table")?;
    if output.success() || output.stderr_text().contains("No such file or directory") {
        return Ok(());
    }
    anyhow::bail!(
        "nft delete table failed ({}): {}",
        output.status,
        output.stderr_text().trim()
    )
}

fn require_nft() -> Result<()> {
    if nft::available() {
        return Ok(());
    }
    bail!("sandbox mesh links need the nftables backend, which is unavailable on this host")
}

fn normalize_protocol(protocol: &str) -> Result<String> {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp".to_string()),
        "udp" => Ok("udp".to_string()),
        other => bail!("mesh link protocol must be tcp or udp, got '{other}'"),
    }
}

fn resolve_workspace_id(
    sandbox: &crate::registry::RegistrySandbox,
    selector: &str,
) -> Result<String> {
    if sandbox.workspaces.contains_key(selector) {
        return Ok(selector.to_string());
    }
    sandbox
        .workspaces
        .iter()
        .find(|(_, workspace)| workspace.name == selector)
        .map(|(id, _)| id.clone())
        .ok_or_else(|| anyhow::anyhow!("workspace '{selector}' not found"))
}

/// One compiled flow: source and destination bridge IPs plus the served port.
///
/// The veth names bind each direction to its physical bridge port. IPs alone
/// do not prove the sender: a workspace can assign itself any bridge address,
/// so a rule that matches only addresses lets one workspace speak as another.
struct Flow {
    from_ip: String,
    to_ip: String,
    from_veth: String,
    to_veth: String,
    port: u16,
    protocol: String,
    comment: String,
}

struct DesiredState {
    flows: Vec<Flow>,
    /// veth interfaces of linked, running workspaces: isolation off.
    participants: BTreeSet<String>,
    /// veth interfaces of all this daemon's running workspaces.
    my_veths: BTreeSet<String>,
}

fn desired_state(state_dir: &Path) -> Result<DesiredState> {
    crate::registry::with_registry(state_dir, |registry| {
        let mut flows = Vec::new();
        let mut participants = BTreeSet::new();
        let mut my_veths = BTreeSet::new();
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                let (Some(ip), true) = (
                    workspace.assigned_ip.as_deref(),
                    workspace.status.is_running(),
                ) else {
                    continue;
                };
                if let Some(octet) = ipam::parse_host_octet(ip) {
                    my_veths.insert(veth::veth_names(octet, &workspace.id).0);
                }
            }
            for link in &sandbox.metadata.mesh_links {
                let (Some(from_ip), Some(to_ip)) = (
                    running_ip(sandbox, &link.from_workspace),
                    running_ip(sandbox, &link.to_workspace),
                ) else {
                    continue;
                };
                let (Some(from_octet), Some(to_octet)) = (
                    ipam::parse_host_octet(from_ip),
                    ipam::parse_host_octet(to_ip),
                ) else {
                    continue;
                };
                let from_veth = veth::veth_names(from_octet, &link.from_workspace).0;
                let to_veth = veth::veth_names(to_octet, &link.to_workspace).0;
                flows.push(Flow {
                    from_ip: from_ip.to_string(),
                    to_ip: to_ip.to_string(),
                    from_veth: from_veth.clone(),
                    to_veth: to_veth.clone(),
                    port: link.port,
                    protocol: link.protocol.clone(),
                    comment: format!(
                        "{} {} -> {}",
                        sandbox.metadata.name, link.from_workspace, link.to_workspace
                    ),
                });
                participants.insert(from_veth);
                participants.insert(to_veth);
            }
        }
        Ok(DesiredState {
            flows,
            participants,
            my_veths,
        })
    })
}

/// The bridge IP of a workspace that is running right now.
fn running_ip<'r>(
    sandbox: &'r crate::registry::RegistrySandbox,
    workspace_id: &str,
) -> Option<&'r str> {
    let workspace = sandbox.workspaces.get(workspace_id)?;
    if !workspace.status.is_running() {
        return None;
    }
    workspace.assigned_ip.as_deref()
}

/// This daemon's table name, stable across restarts and unique per state dir.
fn table_name(state_dir: &Path) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    state_dir.to_string_lossy().hash(&mut hasher);
    format!("enclave-mesh-{:08x}", hasher.finish() as u32)
}

fn render_script(table: &str, flows: &[Flow], veths: &BTreeSet<String>) -> String {
    let mut script = format!("destroy table bridge {table}\ntable bridge {table} {{\n");
    script.push_str("\tchain forward {\n");
    script.push_str("\t\ttype filter hook forward priority 0; policy accept;\n");
    script.push_str("\t\tether type arp accept comment \"enclave-mesh: neighbour discovery\";\n");
    for flow in flows {
        // Each direction is bound to its bridge port: the forward rule only
        // matches packets that entered through the sender's veth, so a
        // workspace cannot speak as another by assigning itself its address.
        script.push_str(&format!(
            "\t\tiifname \"{}\" ether type ip ip saddr {} ip daddr {} {} dport {} accept comment \"enclave-mesh: {}\";\n",
            flow.from_veth, flow.from_ip, flow.to_ip, flow.protocol, flow.port, flow.comment
        ));
        // Replies must belong to a connection the forward rule admitted. Without
        // the conntrack match this rule also accepts fresh connections opened in
        // the reverse direction, which the link never allowed.
        script.push_str(&format!(
            "\t\tiifname \"{}\" ether type ip ip saddr {} ip daddr {} {} sport {} ct state established,related accept comment \"enclave-mesh: {} reply\";\n",
            flow.to_veth, flow.to_ip, flow.from_ip, flow.protocol, flow.port, flow.comment
        ));
    }
    if !veths.is_empty() {
        let set = veths
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect::<Vec<_>>()
            .join(", ");
        script.push_str(&format!(
            "\t\tiifname {{ {set} }} counter drop comment \"enclave-mesh: default deny\";\n"
        ));
        script.push_str(&format!(
            "\t\toifname {{ {set} }} counter drop comment \"enclave-mesh: default deny\";\n"
        ));
    }
    script.push_str("\t}\n}\n");
    script
}

fn apply_table(state_dir: &Path, desired: &DesiredState) -> Result<()> {
    let script = render_script(&table_name(state_dir), &desired.flows, &desired.my_veths);
    let output = HostCommand::new("nft")
        .args(["-f", "-"])
        .stdin(script.into_bytes())
        .run()
        .context("failed to apply the mesh nftables ruleset")?;
    if !output.success() {
        anyhow::bail!(
            "nft -f failed for the mesh ruleset ({}): {}",
            output.status,
            output.stderr_text().trim()
        );
    }
    Ok(())
}

/// Clear isolation on participant ports; restore it on every other local port.
fn set_participant_flags(desired: &DesiredState) -> Result<()> {
    let mut failed = Vec::new();
    for veth in &desired.my_veths {
        let isolated = !desired.participants.contains(veth);
        if let Err(error) = set_isolated(veth, isolated) {
            failed.push(format!("{veth}: {error:#}"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("failed to set bridge isolation: {}", failed.join("; "))
    }
}

/// Restore isolation on workspaces that take part in no link.
fn restore_isolation(veths: &BTreeSet<String>) -> Result<()> {
    let mut failed = Vec::new();
    for veth in veths {
        if let Err(error) = set_isolated(veth, true) {
            failed.push(format!("{veth}: {error:#}"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("failed to restore bridge isolation: {}", failed.join("; "))
    }
}

fn set_isolated(veth: &str, isolated: bool) -> Result<()> {
    let flag = if isolated { "on" } else { "off" };
    HostCommand::new("ip")
        .args([
            "link",
            "set",
            "dev",
            veth,
            "type",
            "bridge_slave",
            "isolated",
            flag,
        ])
        .run_checked()
        .with_context(|| format!("failed to set isolated {flag} on {veth}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_allows_flows_and_denies_the_rest() {
        let flows = vec![Flow {
            from_ip: "10.200.0.60".to_string(),
            to_ip: "10.200.0.61".to_string(),
            from_veth: "veth-60-aaaaaa".to_string(),
            to_veth: "veth-61-bbbbbb".to_string(),
            port: 5432,
            protocol: "tcp".to_string(),
            comment: "shop api -> db".to_string(),
        }];
        let veths = BTreeSet::from(["veth-60-aaaaaa".to_string(), "veth-61-bbbbbb".to_string()]);
        let script = render_script("enclave-mesh-12345678", &flows, &veths);
        assert!(
            script.contains("destroy table bridge enclave-mesh-12345678"),
            "{script}"
        );
        assert!(script.contains("ether type arp accept"), "{script}");
        assert!(
            script.contains("iifname \"veth-60-aaaaaa\" ether type ip ip saddr 10.200.0.60 ip daddr 10.200.0.61 tcp dport 5432 accept"),
            "{script}"
        );
        // Replies are port-bound and conntrack-gated: no reverse connects, no
        // spoofed sources.
        assert!(
            script.contains("iifname \"veth-61-bbbbbb\" ether type ip ip saddr 10.200.0.61 ip daddr 10.200.0.60 tcp sport 5432 ct state established,related accept"),
            "{script}"
        );
        assert!(script.contains("oifname"), "{script}");
        assert!(script.contains("counter drop"), "{script}");
    }

    #[test]
    fn table_names_are_stable_and_distinct() {
        assert_eq!(
            table_name(Path::new("/var/lib/enclave")),
            table_name(Path::new("/var/lib/enclave"))
        );
        assert_ne!(
            table_name(Path::new("/var/lib/enclave")),
            table_name(Path::new("/tmp/other"))
        );
    }

    #[test]
    fn protocols_normalize_and_reject() {
        assert_eq!(normalize_protocol("TCP").unwrap(), "tcp");
        assert_eq!(normalize_protocol("udp").unwrap(), "udp");
        assert!(normalize_protocol("sctp").is_err());
        assert!(normalize_protocol("").is_err());
    }

    #[test]
    fn link_probe_sees_only_sandboxes_with_links() {
        let state_dir = std::env::temp_dir().join(format!(
            "enclave-mesh-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&state_dir).unwrap();
        crate::registry::ensure_registry(&state_dir).unwrap();
        assert!(!has_any_links(&state_dir).unwrap());
        crate::registry::with_registry_mut(&state_dir, |registry| {
            registry.sandboxes.insert(
                "sb".to_string(),
                crate::registry::RegistrySandbox {
                    metadata: crate::sandbox::SandboxMetadata {
                        mesh_links: vec![crate::sandbox::MeshLink {
                            from_workspace: "a".to_string(),
                            to_workspace: "b".to_string(),
                            port: 5432,
                            protocol: "tcp".to_string(),
                        }],
                        ..Default::default()
                    },
                    workspaces: std::collections::BTreeMap::new(),
                },
            );
            Ok(())
        })
        .unwrap();
        assert!(has_any_links(&state_dir).unwrap());
        std::fs::remove_dir_all(&state_dir).unwrap();
    }
}
