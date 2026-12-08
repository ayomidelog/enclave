use super::*;

impl Enforcer {
    /// Check an upstream answer and either relay it (after insertion) or
    /// fail it closed. Every exit emits exactly one record.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn post_process(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        policy: &Arc<WorkspacePolicy>,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        would_deny: bool,
        answer: Vec<u8>,
        used: Option<SocketAddr>,
        started: Instant,
        cache_key: Option<&CacheKey>,
    ) -> Option<Vec<u8>> {
        let elapsed_ms = Some(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        let Some(records) = dns_wire::parse_answers(&answer) else {
            self.bump(|stats| stats.upstream_errors += 1);
            let response = dns_wire::server_failure(packet)?;
            self.emit(
                policy,
                peer,
                transport,
                query,
                name,
                decision,
                soft_verdict(would_deny),
                Vec::new(),
                used,
                elapsed_ms,
            );
            return Some(response);
        };
        let mut would_deny = would_deny;
        if let Some((rule_id, layer, reason)) = self.scan_cname_chain(policy, name, &records) {
            if enforce_deny(policy.compiled.policy.mode, reason) {
                return self.answer_chain_denied(
                    packet,
                    peer,
                    transport,
                    query,
                    name,
                    policy,
                    (rule_id, layer, reason),
                    used,
                    elapsed_ms,
                );
            }
            would_deny = true;
        }
        let mut addrs = answer_addresses(&records);
        addrs.extend(https_hint_addresses(&records));
        addrs.sort();
        addrs.dedup();
        // Without v6 egress, T1 drops every v6 packet early: collapse,
        // insertion, and observation must not see addresses the packet
        // path can never carry, or unusable answers burn set capacity
        // and collapse relays that are safe over v4.
        if !policy.ipv6_egress {
            addrs.retain(|addr| addr.is_ipv4());
        }
        for addr in &addrs {
            // Unusable answers always drop. Private answers drop
            // unless blocking is disabled or a rule explicitly lists
            // the CIDR for this name (the rebinding exception).
            let blocked = dns_wire::is_unusable_answer_ip(addr)
                || (policy.compiled.policy.dns.block_private_answers
                    && dns_wire::is_private_answer_ip(addr)
                    && !rebinding_excepted(&policy.compiled.policy, name, *addr));
            if blocked {
                self.bump(|stats| stats.denied_rebinding += 1);
                let response = dns_wire::server_failure(packet)?;
                self.emit_reason(
                    policy,
                    peer,
                    transport,
                    query.qtype,
                    name.as_str(),
                    RecordVerdict::Deny,
                    Reason::RebindingBlocked,
                    "builtin:rebinding".to_string(),
                    None,
                    Vec::new(),
                    used,
                    elapsed_ms,
                );
                return Some(response);
            }
        }
        // Answer-time collapse: the name decision may have granted through
        // matchers it could not evaluate yet (CIDRs, URLs). Re-run it with
        // each answer address known; the first address that stops granting
        // collapses the relay before anything inserts or caches. Soft modes
        // record the collapse as would_deny and relay, like a name deny.
        // When collapse stands, re-attribute to what actually decided with
        // the address known: the provisional terminal may name a rule that
        // only granted through unknowns, while a list (or another rule)
        // decided. Insertion sets and the record must name the decider.
        // Multi-answer replies share the first address's attribution;
        // collapse already proved every address allows. The owned copy
        // below is what insertion and the record attribute to.
        let mut owned = (*decision).clone();
        if owned.verdict == Verdict::Allow {
            let prototype = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(name.clone()),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            };
            if let Some(collapsed) =
                collapse_with_answers(&policy.compiled.policy, &prototype, &addrs, self.lists())
            {
                if enforce_deny(policy.compiled.policy.mode, collapsed.reason) {
                    return self
                        .answer_denied(packet, peer, transport, query, name, policy, &collapsed);
                }
                would_deny = true;
            } else if let Some(first) = addrs.first() {
                let mut full = prototype.clone();
                full.dst_ip = Some(*first);
                owned = decide(&policy.compiled.policy, &full, self.lists());
            }
        }
        let dns = &policy.compiled.policy.dns;
        let min = u32::try_from(dns.effective_min_ttl()).unwrap_or(u32::MAX);
        let max = u32::try_from(dns.effective_max_ttl()).unwrap_or(u32::MAX);
        let effective = effective_ttl(&records, &answer, min, max);
        let mut relayed = dns_wire::clamp_answer_ttls(&answer, min, max)?;
        if policy.compiled.policy.dns.strip_ech {
            if let Some((stripped, did)) = dns_wire::strip_ech(&relayed) {
                if did {
                    self.bump(|stats| stats.ech_stripped += 1);
                }
                relayed = stripped;
            }
        }
        // Monitor and learn observe without T1 consumers: their rulesets
        // define no per-rule sets, so inserting would only fail closed on
        // missing sets and break the observation the mode exists for.
        if !addrs.is_empty() && policy.compiled.policy.mode == Mode::Enforce {
            // The default admits without a rule; anything else carries
            // the terminal rule's id. The discriminator is the reason, so
            // a user rule literally named "default" still maps by id.
            let rule = (owned.reason != Reason::Default).then_some(owned.terminal.rule_id.as_str());
            let admitted = self.inserts.request(
                peer.ip(),
                policy.generation,
                name.as_str(),
                rule,
                &addrs,
                effective + SET_GRACE_SECS,
            );
            if !admitted {
                self.bump(|stats| stats.insert_refused += 1);
                let response = dns_wire::server_failure(packet)?;
                self.emit_reason(
                    policy,
                    peer,
                    transport,
                    query.qtype,
                    name.as_str(),
                    RecordVerdict::Deny,
                    Reason::Capacity,
                    owned.terminal.rule_id.clone(),
                    owned.terminal.layer,
                    Vec::new(),
                    used,
                    elapsed_ms,
                );
                return Some(response);
            }
            // Admitted answers are resolver observations for the SNI/IP
            // consistency check, with the same lifetime as the T1 entry.
            self.observed
                .note(peer.ip(), name.as_str(), &addrs, effective + SET_GRACE_SECS);
            // DoH endpoints feed the doh sets on top of whatever the
            // policy admitted: protocol drops keep precedence over
            // portless allows, so a refused feed fails the answer
            // closed rather than resolving into a bypass.
            if let Some(doh) = policy.doh.as_deref() {
                if self.doh_endpoint(doh, policy.host_local_allowed, name, &records) {
                    let fed = self.inserts.request_doh(
                        peer.ip(),
                        policy.generation,
                        name.as_str(),
                        &addrs,
                        effective + SET_GRACE_SECS,
                    );
                    if !fed {
                        self.bump(|stats| stats.insert_refused += 1);
                        let response = dns_wire::server_failure(packet)?;
                        self.emit_reason(
                            policy,
                            peer,
                            transport,
                            query.qtype,
                            name.as_str(),
                            RecordVerdict::Deny,
                            Reason::Capacity,
                            "doh-feed".to_string(),
                            None,
                            Vec::new(),
                            used,
                            elapsed_ms,
                        );
                        return Some(response);
                    }
                }
            }
        }
        let answer_strings: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        // Only cache NOERROR/NXDOMAIN: an empty SERVFAIL/REFUSED answer
        // cached for the clamped negative TTL would be served from cache
        // for a minute instead of retrying upstream.
        let cacheable = matches!(dns_wire::rcode(&relayed), Some(0 | 3));
        if let Some(key) = cache_key.filter(|_| cacheable) {
            self.cache.put(
                key.clone(),
                relayed.clone(),
                answer_strings.clone(),
                effective,
            );
        }
        self.emit(
            policy,
            peer,
            transport,
            query,
            name,
            &owned,
            soft_verdict(would_deny),
            answer_strings,
            used,
            elapsed_ms,
        );
        Some(relayed)
    }

    /// Whether the queried name or any CNAME target in the answer
    /// matches the built-in DoH reference. Scanning the chain closes
    /// CNAME-cloaked endpoints (an allow for the queried name must not
    /// smuggle a DoH endpoint's addresses past the doh sets).
    fn doh_endpoint(
        &self,
        reference: &str,
        host_local_allowed: bool,
        name: &NormalizedName,
        records: &[dns_wire::AnswerRecord],
    ) -> bool {
        let mut candidates = vec![name.clone()];
        for record in records {
            if let Some(target) = record.cname_target.as_deref() {
                if let Ok(parsed) = normalize_name(target) {
                    candidates.push(parsed);
                }
            }
        }
        let lists = self.lists();
        candidates.iter().any(|candidate| {
            let ctx = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(candidate.clone()),
                url: None,
                method: None,
                host_local_allowed,
            };
            matches!(
                lists.matches(reference, &ctx, &[], Action::Deny),
                Match3::Yes
            )
        })
    }

    pub(crate) fn decide_name(&self, policy: &WorkspacePolicy, name: &NormalizedName) -> Decision {
        decide(
            &policy.compiled.policy,
            &RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(name.clone()),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            },
            self.lists(),
        )
    }
}
