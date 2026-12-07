use super::*;

impl Enforcer {
    /// Scan the CNAME chain starting at the queried name. Returns the
    /// denying rule attribution when the chain fails the policy's CNAME
    /// mode: chain-aware scans deny rules and lists only (CDN targets need
    /// no separate allow); strict requires every member to be allowed.
    pub(crate) fn scan_cname_chain(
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
}
