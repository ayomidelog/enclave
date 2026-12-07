use std::net::{IpAddr, SocketAddr};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    collapse_with_answers, decide, matches_deny, Decision, ListMatcher, Match3, Reason, RequestCtx,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::policy::{CnameMode, Mode, OnDeny};
use enclave_netpolicy::rule::{Action, Protocol};

use super::super::control::ForwarderStats;
use super::super::dns_wire;
use super::super::forwarder::{forward_tcp, forward_udp};
use super::super::record::{DecisionRecord, RecordVerdict};
use super::cache::{CacheKey, DnsCache};
use super::flight::{Flight, InFlight};
use super::types::{InsertClient, ObservedTable, PolicyTable, WorkspacePolicy, SET_GRACE_SECS};

/// Negative-cache TTL when the authority section carries no usable SOA.
const NEGATIVE_DEFAULT_SECS: u64 = 60;
/// How long a follower waits for the leader's upstream answer before
/// querying itself. Covers the upstream timeout plus post-processing.
const FLIGHT_WAIT: Duration = Duration::from_secs(8);
/// Longest CNAME chain followed before the scan stops (loops).
const MAX_CNAME_HOPS: usize = 16;
/// Upstream list for policies without explicit upstreams comes from the
/// forwarder; a policy never sends upstream traffic from a workspace.
const DNS_PORT: u16 = 53;

/// Policy-enforcing DNS evaluation for workspaces with a pushed policy.
#[derive(Clone)]
pub struct Enforcer {
    pub(crate) policies: PolicyTable,
    inserts: InsertClient,
    cache: Arc<DnsCache>,
    flights: Arc<InFlight>,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    pub(crate) snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
}

impl Enforcer {
    pub fn new(
        policies: PolicyTable,
        inserts: InsertClient,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        observed: Arc<ObservedTable>,
        snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    ) -> Self {
        Self {
            policies,
            inserts,
            cache: Arc::new(DnsCache::new()),
            flights: Arc::new(InFlight::new()),
            records,
            stats,
            observed,
            snapshots,
        }
    }

    fn lists(&self) -> &enclave_netpolicy::lists::SnapshotStore {
        &self.snapshots
    }

    /// The answer cache, so policy installs can evict the workspace
    /// they re-render for.
    pub(crate) fn cache_handle(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    /// The enforcing policy for a querier, if the daemon pushed one.
    pub fn policy_for(&self, querier: &IpAddr) -> Option<Arc<WorkspacePolicy>> {
        self.policies.lock().ok()?.get(querier).cloned()
    }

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
            let response = with_id(&template, query.id);
            self.emit_cached(policy, peer, transport, &query, &name, &decision, answers);
            return Some(response);
        }
        if let Some(flight) = self.flights.join(&key) {
            let waited = Instant::now();
            if let Some(landed) = wait_flight(&flight) {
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
            return self.answer_denied(packet, peer, transport, query, name, policy, &decision);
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

    /// Check an upstream answer and either relay it (after insertion) or
    /// fail it closed. Every exit emits exactly one record.
    #[allow(clippy::too_many_arguments)]
    fn post_process(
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
        if let Some(key) = cache_key {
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

    fn decide_name(&self, policy: &WorkspacePolicy, name: &NormalizedName) -> Decision {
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

    /// Scan the CNAME chain starting at the queried name. Returns the
    /// denying rule attribution when the chain fails the policy's CNAME
    /// mode: chain-aware scans deny rules and lists only (CDN targets need
    /// no separate allow); strict requires every member to be allowed.
    fn scan_cname_chain(
        &self,
        policy: &WorkspacePolicy,
        name: &NormalizedName,
        records: &[dns_wire::AnswerRecord],
    ) -> Option<(String, Option<enclave_netpolicy::policy::Layer>, Reason)> {
        let mut current = name.as_str().to_string();
        for _ in 0..MAX_CNAME_HOPS {
            // Chain ends: every member scanned, nothing denied.
            let next = records
                .iter()
                .find(|record| record.rtype == dns_wire::RTYPE_CNAME && record.owner == current)
                .and_then(|record| record.cname_target.clone())?;
            let Ok(target) = normalize_name(&next) else {
                return Some(("builtin:invalid-name".to_string(), None, Reason::Builtin));
            };
            let ctx = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(target),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            };
            match policy.compiled.policy.dns.cname {
                CnameMode::ChainAware => {
                    if let Some((id, layer)) =
                        matches_deny(&policy.compiled.policy, &ctx, self.lists())
                    {
                        let reason = if id.starts_with("list:") {
                            Reason::List
                        } else {
                            Reason::Rule
                        };
                        return Some((id, Some(layer), reason));
                    }
                }
                CnameMode::Strict => {
                    let decision = decide(&policy.compiled.policy, &ctx, self.lists());
                    if decision.verdict != Verdict::Allow {
                        return Some((
                            decision.terminal.rule_id,
                            decision.terminal.layer,
                            decision.reason,
                        ));
                    }
                }
            }
            current = next;
        }
        // Hop budget spent: if the chain continues past it, members
        // went unscanned, so fail closed rather than admit blind.
        let truncated = records
            .iter()
            .any(|record| record.rtype == dns_wire::RTYPE_CNAME && record.owner == current);
        if truncated {
            return Some((
                "builtin:cname-chain-too-long".to_string(),
                None,
                Reason::Builtin,
            ));
        }
        None
    }

    /// A name that cannot normalize is denied in every mode: it matches no
    /// pattern, so no rule can have admitted it knowingly.
    fn answer_invalid_name(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        raw: &str,
        policy: &WorkspacePolicy,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let query = dns_wire::parse_query(packet)?;
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            raw,
            RecordVerdict::Deny,
            Reason::Builtin,
            "builtin:invalid-name".to_string(),
            None,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// A denied name answers per `on_deny`. Reached only for hard denies;
    /// monitor and learn modes reroute soft denies through the allow path.
    #[allow(clippy::too_many_arguments)]
    fn answer_denied(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
        decision: &Decision,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit(
            policy,
            peer,
            transport,
            query,
            name,
            decision,
            RecordVerdict::Deny,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// A CNAME chain that fails the policy answers like a denied name, and
    /// attributes the chain member's rule rather than the queried name's.
    #[allow(clippy::too_many_arguments)]
    fn answer_chain_denied(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
        denied: (String, Option<enclave_netpolicy::policy::Layer>, Reason),
        used: Option<SocketAddr>,
        elapsed_ms: Option<u64>,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let (rule_id, layer, reason) = denied;
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            name.as_str(),
            RecordVerdict::Deny,
            reason,
            rule_id,
            layer,
            Vec::new(),
            used,
            elapsed_ms,
        );
        Some(response)
    }

    /// AAAA queries for workspaces without IPv6 egress answer empty
    /// NOERROR: the name is allowed, the family is unusable, and the client
    /// falls back to A without delay.
    fn answer_suppressed_aaaa(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
    ) -> Option<Vec<u8>> {
        let query = dns_wire::parse_query(packet)?;
        let decision = self.decide_name(policy, name);
        let response = dns_wire::empty_noerror(packet)?;
        let verdict = match decision.verdict {
            Verdict::Deny if enforce_deny(policy.compiled.policy.mode, decision.reason) => {
                return self
                    .answer_denied(packet, peer, transport, &query, name, policy, &decision);
            }
            Verdict::Deny => RecordVerdict::WouldDeny,
            Verdict::Allow => RecordVerdict::Allow,
        };
        self.emit(
            policy,
            peer,
            transport,
            &query,
            name,
            &decision,
            verdict,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// Emit a record for a decision carried through from `decide`.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        verdict: RecordVerdict,
        answers: Vec<String>,
        used: Option<SocketAddr>,
        upstream_ms: Option<u64>,
    ) {
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            name.as_str(),
            verdict,
            decision.reason,
            decision.terminal.rule_id.clone(),
            decision.terminal.layer,
            answers,
            used,
            upstream_ms,
        );
    }

    /// Emit a record for a follower served from a landed flight. The
    /// decision is re-evaluated (cheap) so the record carries this query's
    /// attribution rather than the leader's.
    #[allow(clippy::too_many_arguments)]
    fn emit_followed(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        answers: Vec<String>,
        waited_ms: Option<u64>,
    ) {
        let verdict = match decision.verdict {
            Verdict::Allow => RecordVerdict::Allow,
            Verdict::Deny if enforce_deny(policy.compiled.policy.mode, decision.reason) => {
                RecordVerdict::Deny
            }
            Verdict::Deny => RecordVerdict::WouldDeny,
        };
        self.emit(
            policy, peer, transport, query, name, decision, verdict, answers, None, waited_ms,
        );
    }

    /// Emit a record for a cached answer. Denies are never cached, so a
    /// deny decision here is always a soft monitor/learn `would_deny`.
    #[allow(clippy::too_many_arguments)]
    fn emit_cached(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        answers: Vec<String>,
    ) {
        let verdict = match decision.verdict {
            Verdict::Allow => RecordVerdict::Allow,
            Verdict::Deny => RecordVerdict::WouldDeny,
        };
        self.emit(
            policy, peer, transport, query, name, decision, verdict, answers, None, None,
        );
    }

    /// Emit a record with explicit attribution, for post-decision failures
    /// (rebinding, capacity) whose reason is not the name's decision.
    #[allow(clippy::too_many_arguments)]
    fn emit_reason(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        qtype: u16,
        name: &str,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: String,
        layer: Option<enclave_netpolicy::policy::Layer>,
        answers: Vec<String>,
        used: Option<SocketAddr>,
        upstream_ms: Option<u64>,
    ) {
        let record = DecisionRecord {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: None,
            tier: Tier::T2,
            verdict,
            mode: policy.compiled.policy.mode,
            reason,
            rule_id: Some(rule_id),
            layer,
            list: None,
            protocol: Some(transport),
            dst_ip: used.map(|upstream| upstream.ip()),
            dst_port: used.map(|upstream| upstream.port()),
            name: Some(name.to_string()),
            qtype: Some(qtype),
            answers,
            client_ip: Some(peer.ip()),
            upstream_ms,
            url: None,
            method: None,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: Some(policy.generation),
            operation_id: None,
        };
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }

    fn bump(&self, update: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            update(&mut stats);
        }
    }
}

/// Whether a deny with `reason` is enforced under `mode`. Monitor and
/// learn allow everything except hardcoded protections, logging the rest
/// as `would_deny`.
fn enforce_deny(mode: Mode, reason: Reason) -> bool {
    mode == Mode::Enforce || reason == Reason::Builtin
}

/// The record verdict for a relayed answer: `would_deny` when a soft
/// (monitor/learn) deny was overridden on the name or the chain.
fn soft_verdict(would_deny: bool) -> RecordVerdict {
    if would_deny {
        RecordVerdict::WouldDeny
    } else {
        RecordVerdict::Allow
    }
}

/// Addresses a follower reports: re-read from the landed bytes so the
/// record matches what the follower was actually sent.
fn landed_answers(landed: &[u8]) -> Vec<String> {
    let mut answers = Vec::new();
    if let Some(records) = dns_wire::parse_answers(landed) {
        answers.extend(answer_addresses(&records).iter().map(ToString::to_string));
        answers.extend(
            https_hint_addresses(&records)
                .iter()
                .map(ToString::to_string),
        );
    }
    answers
}

/// Answer a denied name per the policy's `on_deny`. Sinkhole answers
/// the effective address (explicit, else the proxy-served default);
/// family mismatches answer empty at the wire layer.
fn deny_response(packet: &[u8], dns: &enclave_netpolicy::policy::DnsPolicy) -> Option<Vec<u8>> {
    match dns.on_deny {
        OnDeny::Nxdomain => dns_wire::nxdomain_response(packet),
        OnDeny::Refused => dns_wire::refused_response(packet),
        OnDeny::Sinkhole => dns_wire::sinkhole_response(packet, dns.effective_sinkhole()),
    }
}

/// Whether the packet carries an additional section (EDNS OPT lives here).
fn has_additional(packet: &[u8]) -> bool {
    packet.len() >= 12 && u16::from_be_bytes([packet[10], packet[11]]) > 0
}

/// Rewrite the query id of a shared response template for one waiter.
fn with_id(template: &[u8], id: u16) -> Vec<u8> {
    let mut response = template.to_vec();
    if response.len() >= 2 {
        response[0..2].copy_from_slice(&id.to_be_bytes());
    }
    response
}

/// Wait for a flight to land. `None` means the leader failed or the wait
/// timed out, and the caller queries itself.
fn wait_flight(flight: &Flight) -> Option<Vec<u8>> {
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
fn select_upstreams(policy: &[IpAddr], defaults: &[SocketAddr]) -> Vec<SocketAddr> {
    if policy.is_empty() {
        return defaults.to_vec();
    }
    policy
        .iter()
        .map(|ip| SocketAddr::new(*ip, DNS_PORT))
        .collect()
}

/// A and AAAA addresses across the answer section.
fn answer_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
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
fn https_hint_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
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
fn effective_ttl(records: &[dns_wire::AnswerRecord], answer: &[u8], min: u32, max: u32) -> u64 {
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
fn rebinding_excepted(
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
