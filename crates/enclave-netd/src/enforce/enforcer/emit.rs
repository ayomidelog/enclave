use super::*;

impl Enforcer {
    /// Emit a record for a decision carried through from `decide`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit(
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
    pub(crate) fn emit_followed(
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
    pub(crate) fn emit_cached(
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
    pub(crate) fn emit_reason(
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

    pub(crate) fn bump(&self, update: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            update(&mut stats);
        }
    }
}
