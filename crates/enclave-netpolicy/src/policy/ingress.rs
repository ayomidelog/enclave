use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawIngressPolicy {
    #[serde(default)]
    pub allow_from: Vec<String>,
    #[serde(default)]
    pub deny_from: Vec<String>,
    /// Published ports (`HOST:HOSTPORT:PORT/proto`). Enclavefile-only
    /// provisioning: the file path takes it before converting, and the
    /// compiler rejects bundles that still carry it.
    #[serde(default)]
    pub publish: Vec<String>,
}

impl RawIngressPolicy {
    pub(crate) fn is_empty(&self) -> bool {
        self.allow_from.is_empty() && self.deny_from.is_empty() && self.publish.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressPolicy {
    pub allow_from: Vec<CidrRule>,
    pub deny_from: Vec<CidrRule>,
}

impl IngressPolicy {
    pub fn parse(raw: RawIngressPolicy) -> Result<Self, PolicyError> {
        // `publish` is Enclavefile provisioning, not enforcement: the file
        // path takes it before converting, so a bundle that still carries
        // it is rejected here, uniformly across every compile path.
        if !raw.publish.is_empty() {
            return Err(PolicyError::PublishInBundle);
        }
        let mut allow_from = Vec::with_capacity(raw.allow_from.len());
        for cidr in &raw.allow_from {
            allow_from.push(CidrRule::parse(cidr).map_err(PolicyError::Cidr)?);
        }
        let mut deny_from = Vec::with_capacity(raw.deny_from.len());
        for cidr in &raw.deny_from {
            deny_from.push(CidrRule::parse(cidr).map_err(PolicyError::Cidr)?);
        }
        Ok(Self {
            allow_from,
            deny_from,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.allow_from.is_empty() && self.deny_from.is_empty()
    }

    /// Whether `peer` may reach a published port: an explicit deny wins,
    /// a non-empty allow list admits only its members, and an empty
    /// policy admits everyone (the loopback-only bind default keeps that
    /// posture host-local).
    pub fn admits(&self, peer: IpAddr) -> bool {
        if self.deny_from.iter().any(|cidr| cidr.contains(peer)) {
            return false;
        }
        self.allow_from.is_empty() || self.allow_from.iter().any(|cidr| cidr.contains(peer))
    }
}
