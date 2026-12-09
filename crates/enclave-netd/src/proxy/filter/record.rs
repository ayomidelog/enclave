use super::*;

impl Shared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
    ) -> DecisionRecord {
        DecisionRecord {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: if policy.workspace_name.is_empty() {
                None
            } else {
                Some(policy.workspace_name.clone())
            },
            tier: Tier::T3,
            verdict,
            mode: policy.compiled.policy.mode,
            reason,
            rule_id,
            layer,
            list: None,
            protocol: Some(Protocol::Tcp),
            dst_ip: original.map(|addr| addr.ip()),
            dst_port: original.map(|addr| addr.port()),
            name,
            qtype: None,
            answers: Vec::new(),
            client_ip: Some(client),
            upstream_ms: None,
            url: None,
            method,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: Some(policy.generation),
            operation_id: None,
        }
    }
}

impl Shared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_t4(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
        url: Option<String>,
    ) -> DecisionRecord {
        let mut record = self.record(
            policy, verdict, reason, rule_id, layer, name, method, original, client,
        );
        record.tier = Tier::T4;
        record.url = url;
        record
    }
}
