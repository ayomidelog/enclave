use super::*;

impl Enforcer {
    /// A name that cannot normalize is denied in every mode: it matches no
    /// pattern, so no rule can have admitted it knowingly.
    pub(crate) fn answer_invalid_name(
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
    pub(crate) fn answer_denied(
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
    pub(crate) fn answer_chain_denied(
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
    pub(crate) fn answer_suppressed_aaaa(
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
}
