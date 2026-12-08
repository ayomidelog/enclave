use super::*;

/// Wait for a flight to land. `None` means the leader failed or the wait
/// timed out, and the caller queries itself.
pub(crate) fn wait_flight(
    flight: &Flight,
    upstream_count: usize,
    transport: Protocol,
) -> Option<Vec<u8>> {
    let mut state = flight.state.lock().ok()?;
    // Budget from the leader's worst case, not a flat 8s: per-upstream
    // attempt (5s UDP; TCP connect+read ~15s) times the upstream count,
    // plus two 500ms insert round-trips and margin. A flat wait made
    // followers time out and duplicate uncached upstream queries.
    let per_upstream = match transport {
        Protocol::Tcp => Duration::from_secs(15),
        _ => Duration::from_secs(5),
    };
    let budget = per_upstream * (upstream_count.max(1) as u32)
        + super::super::super::control::INSERT_TIMEOUT * 2
        + Duration::from_secs(2);
    let deadline = Instant::now() + budget;
    loop {
        if let Some(landed) = state.clone() {
            return landed;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let (guard, _) = flight
            .cv
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(|poison| poison.into_inner());
        state = guard;
    }
}

/// Upstream resolvers for one query: the policy's explicit list wins,
/// otherwise the forwarder's host-derived defaults.
pub(crate) fn select_upstreams(policy: &[IpAddr], defaults: &[SocketAddr]) -> Vec<SocketAddr> {
    if policy.is_empty() {
        return defaults.to_vec();
    }
    policy
        .iter()
        .map(|ip| SocketAddr::new(*ip, DNS_PORT))
        .collect()
}
