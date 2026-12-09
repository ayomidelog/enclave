use super::*;

/// Earlier of two expiries wins; `None` (immortal) loses to any date.
pub(crate) fn min_expiry(first: Option<u64>, second: Option<u64>) -> Option<u64> {
    match (first, second) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(until), None) | (None, Some(until)) => Some(until),
        (None, None) => None,
    }
}

/// Record a suffix expiry, keeping the earliest when a base repeats.
/// Last-wins would let a re-listed wildcard outlive its first expiry.
pub(crate) fn note_keyed_expiry(keyed: &mut HashMap<String, u64>, base: &str, until: u64) {
    keyed
        .entry(format!("w:{base}"))
        .and_modify(|held| *held = (*held).min(until))
        .or_insert(until);
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        // A clock before the epoch must expire everything, never
        // immortalize it. Matches decide.rs.
        .unwrap_or(u64::MAX)
}

/// The name plus each parent suffix: `a.b.c` probes `a.b.c`, `b.c`,
/// `c`. Depths past the apex are proper-suffix-only matches.
pub(crate) fn suffix_probes(name: &str) -> Vec<String> {
    let mut probes = vec![name.to_string()];
    let mut rest = name;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        probes.push(rest.to_string());
    }
    probes
}

pub(crate) fn push_cidr(
    rule: &crate::cidr::CidrRule,
    mask: u64,
    expiry: Option<u64>,
    cidr_v4: &mut CidrV4Nets,
    cidr_v6: &mut CidrV6Nets,
) {
    let (net, len) = rule.network();
    match net {
        IpAddr::V4(addr) => {
            cidr_v4
                .entry(len)
                .or_default()
                .push((u32::from(addr), mask, expiry));
        }
        IpAddr::V6(addr) => {
            cidr_v6
                .entry(len)
                .or_default()
                .push((u128::from(addr), mask, expiry));
        }
    }
}

/// Reference parse: `name@version`. Channels resolve daemon-side at
/// apply; netd only ever sees exact versions.
pub(crate) fn split_reference(reference: &str) -> Option<(String, String)> {
    let (name, version) = reference.split_once('@')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}
