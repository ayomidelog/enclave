use super::*;

impl Enforcer {
    /// Evaluate one query under `policy`. `None` means drop it (malformed,
    /// or the packet is not a query at all).
    pub fn handle(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        upstreams: &[SocketAddr],
        policy: &Arc<WorkspacePolicy>,
    ) -> Option<Vec<u8>> {
        let query = dns_wire::parse_query(packet)?;
        if dns_wire::question_count(packet) != Some(1) {
            return dns_wire::formerr_response(packet);
        }
        let name = match normalize_name(&query.name) {
            Ok(name) => name,
            Err(_) => {
                return self.answer_invalid_name(packet, peer, transport, &query.name, policy)
            }
        };
        if query.qtype == dns_wire::RTYPE_AAAA && !policy.ipv6_egress {
            return self.answer_suppressed_aaaa(packet, peer, transport, &name, policy);
        }
        // EDNS queries bypass the cache and flights: a cached template has
        // no OPT record to echo, and sharing one across buffer sizes would
        // answer some queriers with bytes their buffer did not allow.
        if has_additional(packet) {
            return self.resolve(
                packet, peer, transport, upstreams, policy, &query, &name, None,
            );
        }
        let key = CacheKey {
            workspace: peer.ip(),
            generation: policy.generation,
            name: name.as_str().to_string(),
            qtype: query.qtype,
        };
        if let Some((template, answers)) = self.cache.get(&key) {
            self.bump(|stats| stats.cache_hits += 1);
            let decision = self.decide_name(policy, &name);
            // The cache can hold an answer the CURRENT policy denies
            // (install-before-evict window, same-generation swap): a hit
            // must not relay what decide_name would now refuse.
            if decision.verdict == Verdict::Deny
                && enforce_deny(policy.compiled.policy.mode, decision.reason)
            {
                return self
                    .answer_denied(packet, peer, transport, &query, &name, policy, &decision);
            }
            let response = with_id(&template, query.id);
            self.emit_cached(policy, peer, transport, &query, &name, &decision, answers);
            return Some(response);
        }
        if let Some(flight) = self.flights.join(&key) {
            let waited = Instant::now();
            if let Some(landed) = wait_flight(&flight, upstreams.len(), transport) {
                self.bump(|stats| stats.cache_hits += 1);
                let decision = self.decide_name(policy, &name);
                let waited_ms = waited.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                self.emit_followed(
                    policy,
                    peer,
                    transport,
                    &query,
                    &name,
                    &decision,
                    landed_answers(&landed),
                    Some(waited_ms),
                );
                return Some(with_id(&landed, query.id));
            }
            return self.resolve(
                packet, peer, transport, upstreams, policy, &query, &name, None,
            );
        }
        let response = self.resolve(
            packet,
            peer,
            transport,
            upstreams,
            policy,
            &query,
            &name,
            Some(&key),
        );
        self.flights.land(&key, response.clone());
        response
    }

    /// The full pipeline for one query: decide, forward, post-process,
    /// insert, cache. `cache_key` stores the final answer on success.
    #[allow(clippy::too_many_arguments)]
    fn resolve(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        upstreams: &[SocketAddr],
        policy: &Arc<WorkspacePolicy>,
        query: &dns_wire::Query,
        name: &NormalizedName,
        cache_key: Option<&CacheKey>,
    ) -> Option<Vec<u8>> {
        let decision = self.decide_name(policy, name);
        if decision.verdict == Verdict::Deny
            && enforce_deny(policy.compiled.policy.mode, decision.reason)
        {
            return self.answer_denied(packet, peer, transport, &query, &name, policy, &decision);
        }
        let would_deny = decision.verdict == Verdict::Deny;
        let started = Instant::now();
        let selected = select_upstreams(&policy.compiled.policy.dns.upstream, upstreams);
        let mut upstream_answer = None;
        let mut used = selected.first().copied();
        for upstream in &selected {
            let attempt = match transport {
                Protocol::Tcp => forward_tcp(packet, *upstream),
                _ => forward_udp(packet, *upstream),
            };
            if attempt.is_some() {
                used = Some(*upstream);
                upstream_answer = attempt;
                break;
            }
        }
        let Some(answer) = upstream_answer else {
            self.bump(|stats| stats.upstream_errors += 1);
            let response = dns_wire::server_failure(packet)?;
            self.emit(
                policy,
                peer,
                transport,
                query,
                name,
                &decision,
                soft_verdict(would_deny),
                Vec::new(),
                used,
                Some(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),
            );
            return Some(response);
        };
        self.post_process(
            packet, peer, transport, policy, query, name, &decision, would_deny, answer, used,
            started, cache_key,
        )
    }
}
