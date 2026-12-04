use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{bail, Result};

pub const SUBNET_PREFIX: [u8; 3] = [10, 200, 0];
pub const GATEWAY_IP: &str = "10.200.0.1";
pub const GATEWAY_CIDR: &str = "10.200.0.1/32";
pub const SUBNET_CIDR: &str = "10.200.0.0/24";
/// Second infrastructure address on the workspace subnet: the resolver
/// address workspaces in monitor mode point at (`enclave-netd`).
pub const NETD_IP: &str = "10.200.0.2";
/// Transparent-proxy (T3) port, bound by `netd` inside each workspace
/// netns: 80/443 REDIRECT here for SNI/Host decisions, then splice
/// upstream. In-netns because conntrack is per-netns: a cross-namespace
/// DNAT would leave `SO_ORIGINAL_DST` blind to the real destination.
/// Workspaces must not bind it (a conflict fails the T3 listener
/// loudly, leaving the port refused rather than uninspected).
pub const NETD_PROXY_PORT: u16 = 8443;
/// Packet mark on `netd`'s own upstream sockets. The proxy dials from the
/// workspace netns (so T1 gates the upstream leg), and without this the
/// T3 DNAT rules would catch the dial and loop it back into the proxy.
/// Mirrored in `enclave-netd`'s proxy; the two must agree.
///
/// In-netns only: `skb_scrub_packet` clears marks where the packet
/// crosses the netns boundary, so host-side rules must never match on
/// this mark (proven live: marked dials arrive unmarked). The T3
/// exclusion works because it sits in the same netns as the socket.
pub const NETD_UPSTREAM_MARK: u32 = 0xEAC1;
pub const NETD_CIDR: &str = "10.200.0.2/32";

const POOL_START: u8 = 10;

const POOL_END: u8 = 254;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpBitmap {
    bits: [u64; 4],
}

impl IpBitmap {
    pub fn from_used(used: &BTreeSet<u8>) -> Self {
        let mut bitmap = Self { bits: [0; 4] };
        for &octet in used {
            bitmap.mark(octet);
        }
        bitmap
    }

    pub fn mark(&mut self, octet: u8) {
        if !(POOL_START..=POOL_END).contains(&octet) {
            return;
        }
        let index = (octet - POOL_START) as usize;
        self.bits[index / 64] |= 1_u64 << (index % 64);
    }

    pub fn allocate(&self) -> Option<u8> {
        for (word_index, &word) in self.bits.iter().enumerate() {
            let available = !word;
            if available == 0 {
                continue;
            }
            let bit = available.trailing_zeros() as usize;
            let index = word_index * 64 + bit;
            let octet = POOL_START as usize + index;
            if octet <= POOL_END as usize {
                return Some(octet as u8);
            }
        }
        None
    }
}

pub fn allocate_ip(used: &BTreeSet<u8>) -> Result<String> {
    if let Some(octet) = IpBitmap::from_used(used).allocate() {
        return Ok(format_ip(octet));
    }
    bail!(
        "IP address pool exhausted ({}.{}.{}.{}–{}.{}.{}.{})",
        SUBNET_PREFIX[0],
        SUBNET_PREFIX[1],
        SUBNET_PREFIX[2],
        POOL_START,
        SUBNET_PREFIX[0],
        SUBNET_PREFIX[1],
        SUBNET_PREFIX[2],
        POOL_END,
    )
}

/// True when `address` (optionally carrying a prefix length) is inside the
/// Enclave subnet.
pub fn is_in_subnet(address: &str) -> bool {
    let host = address.split('/').next().unwrap_or(address);
    host.parse::<Ipv4Addr>()
        .map(|addr| addr.octets()[..3] == SUBNET_PREFIX)
        .unwrap_or(false)
}

pub fn parse_host_octet(ip: &str) -> Option<u8> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    let octets = addr.octets();
    if octets[0] == SUBNET_PREFIX[0]
        && octets[1] == SUBNET_PREFIX[1]
        && octets[2] == SUBNET_PREFIX[2]
    {
        Some(octets[3])
    } else {
        None
    }
}

fn format_ip(host: u8) -> String {
    format!(
        "{}.{}.{}.{}",
        SUBNET_PREFIX[0], SUBNET_PREFIX[1], SUBNET_PREFIX[2], host
    )
}

#[cfg(test)]
#[path = "../../tests/src/network/ipam.rs"]
mod tests;
