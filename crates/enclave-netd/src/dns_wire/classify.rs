use super::*;

/// Whether an answer address is special enough to distrust.
///
/// A public name resolving to one of these is either DNS rebinding or a
/// misconfiguration: loopback, unspecified, multicast, RFC1918, CGNAT,
/// link-local (which covers the cloud metadata address), or ULA.
pub fn is_special_answer_ip(address: &IpAddr) -> bool {
    is_unusable_answer_ip(address) || is_private_answer_ip(address)
}

/// Answers no stack can meaningfully dial: unspecified and
/// multicast. Always dropped (a 0.0.0.0 answer is a localhost
/// bypass in browsers, not a rebinding judgment call).
pub fn is_unusable_answer_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_unspecified() || address.is_multicast(),
        IpAddr::V6(address) => address.is_unspecified() || address.is_multicast(),
    }
}

/// Private answers: loopback, RFC1918, link-local (covering the
/// 169.254.169.254 metadata endpoint), ULA, and CGNAT (covering
/// 100.100.100.200). Dropped unless the policy disables private
/// blocking or a rule explicitly lists the CIDR.
pub fn is_private_answer_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || is_cgnat(address)
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

fn is_cgnat(address: &Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 0x40
}
