//! Ingress source filtering for published ports.
//!
//! A published port is proxied by the daemon from the host, so the workspace
//! network namespace sees the daemon's loopback connection rather than the
//! original peer. The workspace ingress policy is therefore evaluated here
//! against the peer address before the connection is proxied.
//!
//! New-model workspaces (`netpolicy.json` present) evaluate the document's
//! workspace-layer ingress section; everyone else keeps the legacy rules.
//! Denials bump a daemon-wide counter the network summary reports.

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::network::policy::WorkspaceNetworkPolicy;

static INGRESS_DENIED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Denied published-port connections since daemon start, both models.
pub(crate) fn ingress_denied_total() -> u64 {
    INGRESS_DENIED_TOTAL.load(Ordering::Relaxed)
}

pub(super) fn allow(workspace_path: Option<&Path>, peer: IpAddr, workspace_port: u16) -> bool {
    let Some(workspace_path) = workspace_path else {
        return true;
    };
    if let Some(admitted) = allow_new_model(workspace_path, peer) {
        if !admitted {
            INGRESS_DENIED_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        return admitted;
    }
    let policy = match WorkspaceNetworkPolicy::read(workspace_path) {
        Ok(policy) => policy,
        Err(error) => {
            tracing::warn!(
                path = %workspace_path.display(),
                "failed to read network policy for a published port; denying the connection: {error:#}"
            );
            INGRESS_DENIED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    };
    let admitted = allow_policy(&policy, peer, workspace_port);
    if !admitted {
        INGRESS_DENIED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    admitted
}

/// The new-model verdict, or `None` when the workspace has no document
/// and the legacy rules own the decision. A present-but-unusable
/// document denies: ingress must fail closed.
fn allow_new_model(workspace_path: &Path, peer: IpAddr) -> Option<bool> {
    let doc = match crate::network::policy_doc::read_doc(workspace_path) {
        Ok(doc) => doc?,
        Err(error) => {
            tracing::warn!(
                path = %workspace_path.display(),
                "failed to read new-model policy for a published port; denying the connection: {error:#}"
            );
            return Some(false);
        }
    };
    // A document without a workspace layer carries no ingress section,
    // which admits; the document still owns the workspace, so the legacy
    // rules below never run for it.
    let raw = doc
        .bundle
        .layers
        .get(&enclave_netpolicy::policy::Layer::Workspace)
        .map(|layer| layer.ingress.clone())
        .unwrap_or_default();
    match enclave_netpolicy::policy::IngressPolicy::parse(raw) {
        Ok(ingress) => Some(ingress.admits(peer)),
        Err(error) => {
            tracing::warn!(
                path = %workspace_path.display(),
                "new-model ingress section does not parse; denying the connection: {error}"
            );
            Some(false)
        }
    }
}

fn allow_policy(policy: &WorkspaceNetworkPolicy, peer: IpAddr, workspace_port: u16) -> bool {
    if policy.ingress.is_empty() {
        return true;
    }
    policy.ingress.iter().any(|rule| {
        let protocol_matches = rule
            .protocol
            .as_deref()
            .is_none_or(|protocol| protocol == "tcp");
        let port_matches = rule.ports.is_empty() || rule.ports.contains(&workspace_port);
        let source_matches =
            rule.from.is_empty() || rule.from.iter().any(|target| address_matches(peer, target));
        protocol_matches && port_matches && source_matches
    })
}

fn address_matches(peer: IpAddr, target: &str) -> bool {
    let Some((address, prefix)) = target.split_once('/') else {
        return target
            .parse::<IpAddr>()
            .is_ok_and(|address| address == peer);
    };
    let (Ok(address), Ok(prefix)) = (address.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    match (peer, address) {
        (IpAddr::V4(peer), IpAddr::V4(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(peer) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(peer), IpAddr::V6(network)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (u128::from(peer) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "../../../tests/src/network/publish/filter.rs"]
mod tests;
