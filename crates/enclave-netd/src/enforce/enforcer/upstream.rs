use super::*;

/// Wait for a flight to land. `None` means the leader failed or the wait
/// timed out, and the caller queries itself.
pub(crate) fn wait_flight(flight: &Flight) -> Option<Vec<u8>> {
    let mut state = flight.state.lock().ok()?;
    let deadline = Instant::now() + FLIGHT_WAIT;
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
