pub mod bridge;
pub mod ca;
mod cleanup;
pub mod decision_log;
pub mod dns;
pub mod dns_proxy;
pub mod feeds;
pub(crate) mod fqdn;
pub mod ipam;
pub mod layers;
pub mod learn;
pub mod lists;
pub mod nat;
pub mod netd;
pub mod nft;
pub mod nftgen;
pub mod policy;
pub mod policy_doc;
pub mod profiles;
pub mod publish;
pub mod revoke;
pub mod teardown;
pub mod veth;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Context, Result};

static HOST_NETWORKING_READY: AtomicBool = AtomicBool::new(false);
static HOST_NETWORKING_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static ALLOW_HOST_LOCAL: AtomicBool = AtomicBool::new(false);
static EVENT_BROKER: OnceLock<std::sync::Arc<crate::daemon::events::EventBroker>> = OnceLock::new();

/// Hand the network layer the daemon's event broker. Called once at
/// daemon startup; CLI and test paths never set it, and emission
/// without it is a silent no-op.
pub fn set_event_broker(broker: std::sync::Arc<crate::daemon::events::EventBroker>) {
    let _ = EVENT_BROKER.set(broker);
}

pub(crate) fn event_broker() -> Option<std::sync::Arc<crate::daemon::events::EventBroker>> {
    EVENT_BROKER.get().cloned()
}

/// Let workspaces reach host-local addresses and the metadata endpoint.
///
/// Set once from the daemon configuration at startup; the bridge keeps the
/// protections installed otherwise, regardless of workspace policy.
pub fn set_allow_host_local(allow: bool) {
    ALLOW_HOST_LOCAL.store(allow, Ordering::SeqCst);
}

pub(crate) fn allow_host_local() -> bool {
    ALLOW_HOST_LOCAL.load(Ordering::SeqCst)
}

/// Where the kernel exposes one directory per network interface.
///
/// Interface presence is answered from here rather than by running a tool: it is
/// the same information `ip link` prints, it costs one `stat`, and it cannot be
/// confused by the wording of a command's output. Both the teardown path and the
/// doctor read it, so the path is defined once.
pub(crate) const NET_CLASS_DIR: &str = "/sys/class/net";

/// The iptables binary this host will use, detected once.
///
/// The capability report asks this rather than probing on its own, so the answer is
/// the one the lifecycle will actually use and the probe is paid for once.
pub(crate) fn iptables_binary() -> Result<String> {
    nat::detect_iptables()
}

pub use cleanup::{
    teardown_workspace_network, teardown_workspace_networks, NetworkCleanupFailure,
    NetworkCleanupReport,
};

pub fn ensure_host_networking() -> Result<()> {
    let _guard = HOST_NETWORKING_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| anyhow::anyhow!("host networking setup lock poisoned"))?;
    if HOST_NETWORKING_READY.load(Ordering::SeqCst) && bridge::bridge_is_present()? {
        return Ok(());
    }
    bridge::ensure_bridge().context("failed to set up enclave bridge")?;
    nat::ensure_nat().context("failed to set up NAT")?;
    HOST_NETWORKING_READY.store(true, Ordering::SeqCst);
    Ok(())
}

/// Attach a workspace network at an address the caller already reserved.
///
/// A reservation is what makes concurrent starts safe: the address is chosen
/// while the registry lock is held, so two workspaces starting at the same time
/// cannot both take the first free one. The address is validated against the
/// Enclave subnet here because it comes from persisted state rather than from
/// this call.
#[allow(clippy::too_many_arguments)]
pub fn setup_reserved_workspace_network(
    state_dir: &Path,
    pid: u32,
    reserved_ip: &str,
    workspace_rootfs: &Path,
    workspace_id: &str,
    workspace_name: &str,
    workspace_path: &Path,
    policy: &policy::WorkspaceNetworkPolicy,
) -> Result<String> {
    // The bridge and the NAT rules are shared by every workspace, so this is a
    // no-op after the first start. It is timed because it is on the critical path
    // of every start and a regression here would look like a slow veth setup.
    let host_ready = crate::perf::Timer::new("network.host_ready");
    ensure_host_networking()?;
    drop(host_ready);
    if ipam::parse_host_octet(reserved_ip).is_none() {
        bail!(
            "reserved workspace address {reserved_ip} is not inside the Enclave subnet {}",
            ipam::SUBNET_CIDR
        );
    }
    attach_workspace_network(
        state_dir,
        pid,
        reserved_ip,
        workspace_rootfs,
        workspace_id,
        workspace_name,
        workspace_path,
        policy,
    )?;
    Ok(reserved_ip.to_string())
}

#[allow(clippy::too_many_arguments)]
fn attach_workspace_network(
    state_dir: &Path,
    pid: u32,
    ip: &str,
    workspace_rootfs: &Path,
    workspace_id: &str,
    workspace_name: &str,
    workspace_path: &Path,
    policy: &policy::WorkspaceNetworkPolicy,
) -> Result<()> {
    let host_octet = ipam::parse_host_octet(ip).expect("allocate_ip returned invalid IP");
    let (veth_host, veth_peer) = veth::veth_names(host_octet, workspace_id);

    let result: Result<()> = (|| {
        let veth = crate::perf::Timer::new("network.veth");
        veth::setup_workspace_networking(pid, ip, &veth_host, &veth_peer)
            .with_context(|| format!("failed to set up networking for workspace (ip={ip})"))?;
        drop(veth);

        // A new-model document owns enforcement and DNS outright; the
        // legacy policy beside it must be non-enforcing (mutual exclusion
        // is checked at write time, and re-checked here so a hand-edited
        // pairing fails loud instead of stacking silently).
        let doc = policy_doc::read_doc(workspace_path)?;
        if let Some(doc) = &doc {
            if policy.requires_rules() {
                bail!(
                    "workspace has both a new-model policy and an enforcing legacy policy; \
                     remove one before starting"
                );
            }
            let policy_timer = crate::perf::Timer::new("network.policy");
            crate::workspace::apply_netpolicy_to_target(
                state_dir,
                crate::workspace::ApplyTarget {
                    workspace_path: workspace_path.to_path_buf(),
                    workspace_name: workspace_name.to_string(),
                    pid: Some(pid),
                    runtime_starttime_ticks: None,
                    assigned_ip: Some(ip.to_string()),
                    running: true,
                    fresh: true,
                    rootfs_path: Some(workspace_rootfs.to_path_buf()),
                },
                doc,
            )
            .with_context(|| "failed to apply network policy for workspace")?;
            drop(policy_timer);
        } else {
            let policy_timer = crate::perf::Timer::new("network.policy");
            policy.apply(pid).with_context(|| {
                format!("failed to apply network policy for workspace (ip={ip})")
            })?;
            if nft::available() && nft::requires_proxy(policy) {
                dns_proxy::ensure_running(state_dir)
                    .with_context(|| "failed to start the DNS proxy for workspace policy")?;
            }
            drop(policy_timer);
        }

        let rules = crate::perf::Timer::new("network.rules");
        nat::ensure_workspace_anti_spoofing(&veth_host, ip, workspace_id)
            .with_context(|| format!("failed to install anti-spoofing rules for {}", veth_host))?;
        drop(rules);

        let dns = crate::perf::Timer::new("network.dns");
        if doc.is_some() {
            // The orchestrator provisioned the resolver through /proc; the
            // same files the rootfs path would reach.
        } else if nft::available() && nft::requires_proxy(policy) {
            dns::provision_proxy_resolv_conf(workspace_rootfs, ipam::GATEWAY_IP)
                .with_context(|| "failed to provision proxy DNS for workspace")?;
        } else if crate::workspace::network_monitor_enabled(workspace_path) {
            netd::ensure_running(state_dir)
                .with_context(|| "failed to start monitor DNS for workspace")?;
            dns::provision_netd_resolv_conf(workspace_rootfs, ipam::NETD_IP)
                .with_context(|| "failed to provision monitor DNS for workspace")?;
        } else {
            dns::provision_resolv_conf(workspace_rootfs)
                .with_context(|| "failed to provision DNS for workspace")?;
        }
        dns::provision_etc_hosts(workspace_rootfs)
            .with_context(|| "failed to provision /etc/hosts for workspace")?;
        dns::provision_apt_sandbox_override(workspace_rootfs)
            .with_context(|| "failed to provision apt sandbox override for workspace")?;
        drop(dns);
        Ok(())
    })();
    if let Err(err) = result {
        let cleanup = teardown_workspace_network(ip, workspace_id);
        if cleanup.is_complete() {
            return Err(err);
        }
        return Err(err.context(format!(
            "workspace network rollback incomplete: {cleanup:?}"
        )));
    }

    Ok(())
}

pub fn collect_used_ips<'a, I>(ips: I) -> BTreeSet<u8>
where
    I: Iterator<Item = &'a str>,
{
    ips.filter_map(ipam::parse_host_octet).collect()
}

/// The host octets that another daemon's Enclave workspaces are already using.
///
/// The registry is not the only record of which addresses are taken. A second
/// daemon with its own state directory allocates from its own empty pool, and both
/// daemons attach to the same bridge, so the two can hand the same address to two
/// workspaces without either registry disagreeing with the other. The address
/// itself is inside a network namespace and invisible from the host, but the
/// interface name is not: a host veth is named for the octet it carries, so an
/// interface on the bridge names an octet that is in use, whoever created it.
///
/// The bridge membership is the part that makes this an answer rather than a guess.
/// A named interface that is not on the bridge is not necessarily another daemon's
/// workspace: it is also the shape of a leftover from a start that failed, which
/// this daemon's own next start replaces rather than routes around. Only a member of
/// the bridge is evidence of an address something else is holding.
///
/// An interface whose name carries one of `own_hashes` is this daemon's own, for the
/// workspace that hash is derived from, because the hash is a function of the
/// workspace id and of nothing else. When the registry does not currently expect it,
/// it is a leftover: the address it was built for is not one any record names. That
/// happens when a teardown was forced or a registry was repaired away, and the next
/// start of that workspace replaces the interface rather than building its pair under
/// a second name. Counting it would instead hand the workspace a different address
/// and leave the leftover on the bridge forever, holding an octet that no record
/// names and no command releases.
///
/// A workspace id ends in twelve random hex characters, so two daemons naming a
/// workspace the same thing still produce different ids, and therefore different
/// hashes. A hash in this daemon's registry is not another daemon's to produce.
///
/// A live workspace's address is in the registry, so excluding its interface here
/// takes nothing away: the caller has already counted that octet. Only a leftover is
/// freed by this, and only for the workspace that owns it.
///
/// Reading this is one directory listing, and it makes the allocator refuse an
/// address another daemon's workspace is holding rather than trusting a registry
/// that cannot see it.
pub fn host_veth_octets_held_by_others(own_hashes: &BTreeSet<String>) -> BTreeSet<u8> {
    let Ok(entries) = std::fs::read_dir(NET_CLASS_DIR) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .filter(|name| veth::is_enclave_veth_name(name))
        .filter(|name| veth::is_bridge_member(name))
        .filter(|name| veth::hash_from_name(name).is_some_and(|hash| !own_hashes.contains(hash)))
        .filter_map(|name| veth::octet_from_veth_name(&name))
        .collect()
}

pub fn cleanup_host_networking() {
    let Ok(_guard) = HOST_NETWORKING_LOCK.get_or_init(|| Mutex::new(())).lock() else {
        tracing::warn!("host networking cleanup lock poisoned");
        return;
    };
    let bridge_removed = match bridge::remove_bridge_if_idle() {
        Ok(removed) => removed,
        Err(err) => {
            tracing::warn!("failed to remove idle bridge: {err:#}");
            false
        }
    };

    if bridge_removed {
        if let Err(err) = nat::remove_nat() {
            tracing::warn!("failed to remove NAT rule: {err:#}");
        }
        HOST_NETWORKING_READY.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
#[path = "../../tests/src/network/cleanup.rs"]
mod tests;
