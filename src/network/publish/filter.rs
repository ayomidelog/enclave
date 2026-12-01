//! Ingress source filtering for published ports.
//!
//! A published port is proxied by the daemon from the host, so the workspace
//! network namespace sees the daemon's loopback connection rather than the
//! original peer. The workspace ingress policy is therefore evaluated here
//! against the peer address before the connection is proxied.

use std::net::IpAddr;
use std::path::Path;

use crate::network::policy::WorkspaceNetworkPolicy;

pub(super) fn allow(workspace_path: Option<&Path>, peer: IpAddr, workspace_port: u16) -> bool {
    let Some(workspace_path) = workspace_path else {
        return true;
    };
    let policy = match WorkspaceNetworkPolicy::read(workspace_path) {
        Ok(policy) => policy,
        Err(error) => {
            tracing::warn!(
                path = %workspace_path.display(),
                "failed to read network policy for a published port; denying the connection: {error:#}"
            );
            return false;
        }
    };
    allow_policy(&policy, peer, workspace_port)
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
