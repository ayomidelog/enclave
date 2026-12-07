use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OnDeny {
    Nxdomain,
    Refused,
    Sinkhole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CnameMode {
    ChainAware,
    Strict,
}

/// Default sinkhole address (TEST-NET-1, RFC 5737): denied names
/// resolve here when `on_deny` is sinkhole without an explicit
/// address. T3 REDIRECTs it to the proxy, whose deny path serves the
/// block page, so HTTP clients get an explanation instead of a hang.
pub const DEFAULT_SINKHOLE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

/// Default floor/ceiling for answer TTL clamping when the policy
/// leaves them unset.
pub const DEFAULT_MIN_TTL_SECS: u64 = 30;
pub const DEFAULT_MAX_TTL_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsPolicy {
    #[serde(default)]
    pub upstream: Vec<IpAddr>,
    #[serde(default = "default_on_deny")]
    pub on_deny: OnDeny,
    #[serde(default)]
    pub sinkhole_address: Option<IpAddr>,
    #[serde(default = "default_true")]
    pub block_private_answers: bool,
    #[serde(default = "default_true")]
    pub strip_ech: bool,
    #[serde(default = "default_cname")]
    pub cname: CnameMode,
    /// Floor for answer TTL clamping. Unset means 30s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ttl_secs: Option<u64>,
    /// Ceiling for answer TTL clamping. Unset means 3600s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
}

fn default_on_deny() -> OnDeny {
    OnDeny::Nxdomain
}

pub(crate) fn default_true() -> bool {
    true
}

fn default_cname() -> CnameMode {
    CnameMode::ChainAware
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            upstream: Vec::new(),
            on_deny: OnDeny::Nxdomain,
            sinkhole_address: None,
            block_private_answers: true,
            strip_ech: true,
            cname: CnameMode::ChainAware,
            min_ttl_secs: None,
            max_ttl_secs: None,
        }
    }
}

impl DnsPolicy {
    /// The address sinkholed names resolve to: explicit wins, else the
    /// proxy-served default. AAAA queries against a v4 answer (or the
    /// reverse) answer empty at the wire layer, never fabricated.
    pub fn effective_sinkhole(&self) -> IpAddr {
        self.sinkhole_address.unwrap_or(DEFAULT_SINKHOLE_V4)
    }

    /// Effective TTL clamp bounds: explicit wins, else the defaults.
    pub fn effective_min_ttl(&self) -> u64 {
        self.min_ttl_secs.unwrap_or(DEFAULT_MIN_TTL_SECS)
    }

    /// Effective TTL clamp bounds: explicit wins, else the defaults.
    pub fn effective_max_ttl(&self) -> u64 {
        self.max_ttl_secs.unwrap_or(DEFAULT_MAX_TTL_SECS)
    }
}
