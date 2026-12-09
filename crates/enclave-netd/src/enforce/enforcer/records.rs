use super::*;

/// A and AAAA addresses across the answer section.
pub(crate) fn answer_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for record in records {
        match record.rtype {
            dns_wire::RTYPE_A if record.rdata.len() == 4 => {
                addrs.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                )));
            }
            dns_wire::RTYPE_AAAA if record.rdata.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&record.rdata);
                addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }
    addrs
}

/// Address hints across the answer section's HTTPS/SVCB records.
pub(crate) fn https_hint_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for record in records {
        if let Some(hints) = record.https.as_ref() {
            addrs.extend(hints.v4.iter().map(|ip| IpAddr::V4(*ip)));
            addrs.extend(hints.v6.iter().map(|ip| IpAddr::V6(*ip)));
        }
    }
    addrs
}

/// The effective TTL of an answer: the tightest clamped answer TTL, or
/// the clamped SOA minimum for answers without records. Bounds come
/// from the workspace DNS policy (defaults 30/3600s).
pub(crate) fn effective_ttl(
    records: &[dns_wire::AnswerRecord],
    answer: &[u8],
    min: u32,
    max: u32,
) -> u64 {
    if records.is_empty() {
        let negative = dns_wire::soa_minimum(answer).unwrap_or(NEGATIVE_DEFAULT_SECS as u32);
        return u64::from(negative.clamp(min, max));
    }
    records
        .iter()
        .map(|record| u64::from(record.ttl.clamp(min, max)))
        .min()
        .unwrap_or(u64::from(min))
}

/// Whether `addr` in an answer for `name` is covered by an allow rule
/// that explicitly lists its CIDR: the rebinding exception. URL rules
/// cannot except (their conditions are unevaluated at T2), and list
/// contents are not consulted here, only static rules.
pub(crate) fn rebinding_excepted(
    policy: &enclave_netpolicy::policy::Policy,
    name: &NormalizedName,
    addr: IpAddr,
) -> bool {
    policy.layers.values().any(|layer| {
        layer.rules.iter().any(|rule| {
            rule.action == Action::Allow
                && rule.urls.is_empty()
                && rule.cidrs.iter().any(|cidr| cidr.contains(addr))
                && (rule.domains.is_empty()
                    || rule.domains.iter().any(|pattern| pattern.matches(name)))
        })
    })
}
