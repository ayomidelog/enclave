use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct WorkspaceNetworkPolicy {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub default: PolicyDefault,
    #[serde(default)]
    pub egress: Vec<EgressRule>,
    #[serde(default)]
    pub ingress: Vec<IngressRule>,
    #[serde(default)]
    pub dns: NetworkDnsPolicy,
    #[serde(default)]
    pub limits: NetworkLimits,
}

impl Default for WorkspaceNetworkPolicy {
    fn default() -> Self {
        Self {
            preset: None,
            default: PolicyDefault::Allow,
            egress: Vec::new(),
            ingress: Vec::new(),
            dns: NetworkDnsPolicy::default(),
            limits: NetworkLimits::default(),
        }
    }
}

impl WorkspaceNetworkPolicy {
    pub fn requires_rules(&self) -> bool {
        self.default == PolicyDefault::Deny
            || !self.egress.is_empty()
            || !self.ingress.is_empty()
            || self.limits.egress_bps.is_some()
            || self.limits.max_connections.is_some()
            || self.dns.mode == DnsMode::Disabled
    }

    pub fn has_fqdn(&self) -> bool {
        self.egress
            .iter()
            .flat_map(|rule| rule.to.iter())
            .any(|target| IpAddr::from_str(target).is_err() && !target.contains('/'))
    }
}
