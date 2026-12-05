//! CIDR matching for rules and ceilings.
//!
//! Bare IPs are accepted and treated as host routes (/32, /128).
//! IPv4-mapped IPv6 addresses are normalized to IPv4 before matching so a
//! v4 rule cannot be bypassed by writing the same address in v6 form.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrRule(ipnet::IpNet);

impl CidrRule {
    pub fn parse(input: &str) -> Result<Self, CidrError> {
        if let Ok(net) = ipnet::IpNet::from_str(input) {
            return Ok(Self(net));
        }
        if let Ok(IpAddr::V4(addr)) = IpAddr::from_str(input) {
            return Ok(Self(ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(addr, 32).expect("valid /32"),
            )));
        }
        if let Ok(IpAddr::V6(addr)) = IpAddr::from_str(input) {
            return Ok(Self(ipnet::IpNet::V6(
                ipnet::Ipv6Net::new(addr, 128).expect("valid /128"),
            )));
        }
        Err(CidrError(input.to_string()))
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        self.0.contains(&normalize_ip(addr))
    }

    /// The network in `address/prefix` form, as nft interval sets spell it.
    /// Host bits truncate and host routes render with their full prefix
    /// (`/32`, `/128`), so every output is a canonical network address.
    pub fn as_cidr(&self) -> String {
        match &self.0 {
            ipnet::IpNet::V4(net) => format!("{}/{}", net.network(), net.prefix_len()),
            ipnet::IpNet::V6(net) => format!("{}/{}", net.network(), net.prefix_len()),
        }
    }

    /// Whether this network is IPv6 (and belongs in a v6 set).
    pub fn is_ipv6(&self) -> bool {
        matches!(self.0, ipnet::IpNet::V6(_))
    }

    /// The masked network address plus prefix length, for indexed
    /// CIDR tables (list snapshots group networks by length).
    pub fn network(&self) -> (IpAddr, u8) {
        match &self.0 {
            ipnet::IpNet::V4(net) => (IpAddr::V4(net.network()), net.prefix_len()),
            ipnet::IpNet::V6(net) => (IpAddr::V6(net.network()), net.prefix_len()),
        }
    }

    /// True when `other` is fully inside this network.
    pub fn covers(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (ipnet::IpNet::V4(outer), ipnet::IpNet::V4(inner)) => {
                outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
            }
            (ipnet::IpNet::V6(outer), ipnet::IpNet::V6(inner)) => {
                outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
            }
            _ => false,
        }
    }
}

/// Map IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to IPv4.
pub fn normalize_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub fn is_loopback(addr: IpAddr) -> bool {
    normalize_ip(addr).is_loopback()
}

pub fn is_private(addr: IpAddr) -> bool {
    match normalize_ip(addr) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrError(pub String);

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR or IP address '{}'", self.0)
    }
}

impl std::error::Error for CidrError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn cidr_and_host_routes_match() {
        let net = CidrRule::parse("10.20.0.0/16").unwrap();
        assert!(net.contains("10.20.9.9".parse().unwrap()));
        assert!(!net.contains("10.21.0.1".parse().unwrap()));
        let host = CidrRule::parse("192.0.2.1").unwrap();
        assert!(host.contains("192.0.2.1".parse().unwrap()));
        assert!(!host.contains("192.0.2.2".parse().unwrap()));
        let v6 = CidrRule::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_matches_ipv4_rules() {
        let net = CidrRule::parse("10.0.0.0/8").unwrap();
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001));
        assert!(net.contains(mapped));
    }

    #[test]
    fn invalid_cidrs_are_rejected() {
        assert!(CidrRule::parse("10.0.0.0/33").is_err());
        assert!(CidrRule::parse("not-an-ip").is_err());
        assert!(CidrRule::parse("10.0.0.0/").is_err());
    }
}
