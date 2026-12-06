//! Policy documents and layers.
//!
//! Each layer (system, project, template, workspace) carries an optional
//! default, rules, list references, and — for system and project only — an
//! allow ceiling. [`Policy`] assembles the layers present for one
//! workspace; [`crate::decide`] evaluates requests against it.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::cidr::CidrRule;
use super::pattern::DomainPattern;
use super::psl::wildcard_base_permitted;
use super::rule::{Action, EnforcementLevel, RawRule, Rule};

pub const MAX_INLINE_PATTERNS: usize = 10_000;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    System,
    Project,
    Template,
    Workspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Enforce,
    Monitor,
    Learn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    Allow,
    Deny,
}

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

fn default_true() -> bool {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TcpResponse {
    Reset,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HttpResponse {
    #[serde(rename = "403-page")]
    Page403,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TlsResponse {
    Close,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResponsePolicy {
    #[serde(default = "default_tcp_response")]
    pub tcp: TcpResponse,
    #[serde(default = "default_http_response")]
    pub http: HttpResponse,
    #[serde(default = "default_tls_response")]
    pub tls: TlsResponse,
}

fn default_tcp_response() -> TcpResponse {
    TcpResponse::Reset
}

fn default_http_response() -> HttpResponse {
    HttpResponse::Page403
}

fn default_tls_response() -> TlsResponse {
    TlsResponse::Close
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            tcp: TcpResponse::Reset,
            http: HttpResponse::Page403,
            tls: TlsResponse::Close,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum QuicMode {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuicPolicy {
    #[serde(default = "default_quic_mode")]
    pub mode: QuicMode,
}

fn default_quic_mode() -> QuicMode {
    QuicMode::Block
}

impl Default for QuicPolicy {
    fn default() -> Self {
        Self {
            mode: QuicMode::Block,
        }
    }
}

/// Transparent-proxy (T3) behavior: which ports peek TLS, and how the
/// edge cases decide. `None` actions fall back to the policy default:
/// allowlist mode denies, blocklist mode logs (mismatch) or allows
/// (unknown protocol).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsPolicy {
    /// Extra ports (beyond 443) whose connections peek TLS. Port 80 is
    /// always HTTP-handled; detection is by first bytes regardless.
    #[serde(default)]
    pub tls_ports: Vec<u16>,
    /// Allow TLS without SNI even when the destination IP is not
    /// CIDR-authorized. Default false (`reason = "no_sni"`).
    #[serde(default)]
    pub allow_no_sni: bool,
    /// Check SNI against resolver-observed addresses for the workspace.
    /// Default false (opt-in); allowlist mode already drops spoofed
    /// destinations at T1 via the proxied upstream leg.
    #[serde(default)]
    pub verify_sni_ip: bool,
    #[serde(default)]
    pub mismatch_action: Option<MismatchAction>,
    #[serde(default)]
    pub unknown_protocol: Option<UnknownProtocol>,
    #[serde(default = "default_ech_mode")]
    pub ech: EchMode,
    /// Name the rule in HTTP 403 bodies. Default true; false hides it.
    #[serde(default = "default_true")]
    pub reveal_rule: bool,
    /// Serve direct dials to the proxy listener as an explicit proxy
    /// (CONNECT + absolute/origin-form GET, resolved through policy DNS
    /// so grants apply). Default false: direct dials refuse, and the
    /// transparent path rejects CONNECT. Explicit is always in addition
    /// to transparent interception, never instead of it.
    #[serde(default)]
    pub explicit_proxy: bool,
    /// Idle seconds before a spliced connection closes, 1..=86400.
    /// Default 900 (15 min, matching NAT/conntrack expectations).
    /// Clamped, never disabled: an unclosable splice is a per-workspace
    /// resource-exhaustion vector.
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Hosts never TLS-intercepted (exact or `*.suffix` patterns):
    /// pinned or fragile endpoints that must splice opaque even when
    /// https URL rules would otherwise intercept them. SNI-only
    /// enforcement still applies; URL rules never match their traffic.
    #[serde(default)]
    pub no_intercept: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MismatchAction {
    Deny,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UnknownProtocol {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EchMode {
    Block,
    OuterSniOnly,
}

fn default_ech_mode() -> EchMode {
    EchMode::Block
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            tls_ports: Vec::new(),
            allow_no_sni: false,
            verify_sni_ip: false,
            mismatch_action: None,
            unknown_protocol: None,
            ech: EchMode::Block,
            reveal_rule: true,
            explicit_proxy: false,
            idle_timeout_secs: None,
            no_intercept: Vec::new(),
        }
    }
}

impl TlsPolicy {
    /// Whether the policy carries no TLS overrides (skipped in renders).
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Effective SNI-mismatch action: explicit wins, otherwise deny in
    /// allowlist mode and log in blocklist mode.
    pub fn resolve_mismatch(&self, default: DefaultAction) -> MismatchAction {
        self.mismatch_action.unwrap_or(match default {
            DefaultAction::Deny => MismatchAction::Deny,
            DefaultAction::Allow => MismatchAction::Log,
        })
    }

    /// Effective unknown-protocol action: explicit wins, otherwise deny
    /// in allowlist mode and allow in blocklist mode.
    pub fn resolve_unknown(&self, default: DefaultAction) -> UnknownProtocol {
        self.unknown_protocol.unwrap_or(match default {
            DefaultAction::Deny => UnknownProtocol::Deny,
            DefaultAction::Allow => UnknownProtocol::Allow,
        })
    }

    /// Effective splice idle timeout: explicit wins clamped to
    /// 1s..=24h, otherwise the 15-minute default.
    pub fn resolve_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle_timeout_secs.unwrap_or(900).clamp(1, 86_400))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawListReference {
    #[serde(rename = "use")]
    pub reference: String,
    pub action: Action,
    #[serde(default)]
    pub exceptions: Vec<String>,
    /// Category selection: only entries carrying one of these count.
    /// Empty selects everything in the list.
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListReference {
    pub reference: String,
    pub action: Action,
    pub exceptions: Vec<DomainPattern>,
    pub categories: Vec<String>,
}

impl ListReference {
    pub fn parse(raw: RawListReference, admin: AdminFlags) -> Result<Self, PolicyError> {
        if raw.reference.is_empty() || !raw.reference.contains('@') {
            return Err(PolicyError::BadListReference(raw.reference));
        }
        let mut exceptions = Vec::with_capacity(raw.exceptions.len());
        for pattern in &raw.exceptions {
            let parsed = DomainPattern::parse(pattern).map_err(PolicyError::Domain)?;
            check_wildcard_safety(&parsed, admin)?;
            exceptions.push(parsed);
        }
        let mut categories = raw.categories;
        categories.sort();
        categories.dedup();
        Ok(Self {
            reference: raw.reference,
            action: raw.action,
            exceptions,
            categories,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawCeiling {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ceiling {
    pub domains: Vec<DomainPattern>,
    pub cidrs: Vec<CidrRule>,
}

impl Ceiling {
    pub fn parse(raw: RawCeiling, admin: AdminFlags) -> Result<Self, PolicyError> {
        let mut domains = Vec::with_capacity(raw.domains.len());
        for pattern in &raw.domains {
            let parsed = DomainPattern::parse(pattern).map_err(PolicyError::Domain)?;
            check_wildcard_safety(&parsed, admin)?;
            domains.push(parsed);
        }
        let mut cidrs = Vec::with_capacity(raw.cidrs.len());
        for cidr in &raw.cidrs {
            cidrs.push(CidrRule::parse(cidr).map_err(PolicyError::Cidr)?);
        }
        Ok(Self { domains, cidrs })
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.cidrs.is_empty()
    }
}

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
    fn is_empty(&self) -> bool {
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawLayerDocument {
    #[serde(default)]
    pub default: Option<DefaultAction>,
    #[serde(default)]
    pub rules: Vec<RawRule>,
    #[serde(default)]
    pub lists: Vec<RawListReference>,
    /// Named list profiles to include. The daemon expands these
    /// store-side before compiling (explicit lists first, then
    /// profiles in named order); offline tools without the store
    /// refuse bundles that name any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub ceiling: Option<RawCeiling>,
    #[serde(default, skip_serializing_if = "RawIngressPolicy::is_empty")]
    pub ingress: RawIngressPolicy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayerPolicy {
    pub default: Option<DefaultAction>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListReference>,
    pub ceiling: Option<Ceiling>,
    pub ingress: IngressPolicy,
}

/// Admin-level switches that validation needs.
///
/// Serialized across the daemon→netd policy push so both sides compile
/// with identical flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct AdminFlags {
    pub allow_suffix_wildcards: bool,
}

impl LayerPolicy {
    pub fn parse(
        raw: RawLayerDocument,
        layer: Layer,
        policy_level: EnforcementLevel,
        admin: AdminFlags,
    ) -> Result<Self, PolicyError> {
        if !raw.profiles.is_empty() {
            return Err(PolicyError::UnexpandedProfiles(raw.profiles.clone()));
        }
        if raw.ceiling.is_some() && !matches!(layer, Layer::System | Layer::Project) {
            return Err(PolicyError::CeilingBelowProject(layer));
        }
        let ingress_empty = raw.ingress.allow_from.is_empty() && raw.ingress.deny_from.is_empty();
        if !ingress_empty && !matches!(layer, Layer::Workspace) {
            return Err(PolicyError::IngressAboveWorkspace(layer));
        }
        let mut rules = Vec::with_capacity(raw.rules.len());
        for (index, raw_rule) in raw.rules.into_iter().enumerate() {
            let rule = Rule::parse(raw_rule, index).map_err(|error| PolicyError::Rule {
                layer,
                index,
                error,
            })?;
            if let Some(level) = rule.enforcement {
                if level < policy_level {
                    return Err(PolicyError::EnforcementBelowPolicy { layer, index });
                }
            }
            for pattern in &rule.domains {
                check_wildcard_safety(pattern, admin)?;
            }
            for url in &rule.urls {
                check_wildcard_safety(&url.host, admin)?;
            }
            rules.push(rule);
        }
        let mut lists = Vec::with_capacity(raw.lists.len());
        for raw_list in raw.lists {
            lists.push(ListReference::parse(raw_list, admin)?);
        }
        let ceiling = raw
            .ceiling
            .map(|raw| Ceiling::parse(raw, admin))
            .transpose()?
            .filter(|ceiling| !ceiling.is_empty());
        let ingress = IngressPolicy::parse(raw.ingress)?;
        Ok(Self {
            default: raw.default,
            rules,
            lists,
            ceiling,
            ingress,
        })
    }

    pub fn inline_pattern_count(&self) -> usize {
        self.rules
            .iter()
            .map(|rule| rule.domains.len() + rule.urls.len() + rule.cidrs.len())
            .sum()
    }
}

fn check_wildcard_safety(pattern: &DomainPattern, admin: AdminFlags) -> Result<(), PolicyError> {
    if matches!(
        pattern,
        DomainPattern::Subdomains(_) | DomainPattern::ApexAndSubdomains(_)
    ) && !wildcard_base_permitted(pattern.base(), admin.allow_suffix_wildcards)
    {
        return Err(PolicyError::SuffixWildcard(
            pattern.base().as_str().to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub layers: BTreeMap<Layer, LayerPolicy>,
    pub mode: Mode,
    pub enforcement: EnforcementLevel,
    pub dns: DnsPolicy,
    pub response: ResponsePolicy,
    pub quic: QuicPolicy,
    pub tls: TlsPolicy,
}

impl Policy {
    pub fn assemble(
        layers: BTreeMap<Layer, LayerPolicy>,
        mode: Mode,
        enforcement: EnforcementLevel,
        dns: DnsPolicy,
        response: ResponsePolicy,
        quic: QuicPolicy,
        tls: TlsPolicy,
    ) -> Result<Self, PolicyError> {
        let patterns: usize = layers.values().map(LayerPolicy::inline_pattern_count).sum();
        if patterns > MAX_INLINE_PATTERNS {
            return Err(PolicyError::TooManyPatterns(patterns));
        }
        if dns.effective_min_ttl() > dns.effective_max_ttl() {
            return Err(PolicyError::InvertedTtlBounds {
                min: dns.effective_min_ttl(),
                max: dns.effective_max_ttl(),
            });
        }
        Ok(Self {
            layers,
            mode,
            enforcement,
            dns,
            response,
            quic,
            tls,
        })
    }

    pub fn effective_default(&self) -> DefaultAction {
        for layer in [
            Layer::System,
            Layer::Project,
            Layer::Template,
            Layer::Workspace,
        ] {
            if let Some(default) = self.layers.get(&layer).and_then(|policy| policy.default) {
                return default;
            }
        }
        DefaultAction::Deny
    }

    /// The URL-scoped projection for T4: the policy with only
    /// URL-bearing rules retained (every layer) and lists cleared.
    /// `None` when no rule carries URL matchers. The T4 filter decides
    /// covered hosts against this so a connection-level CIDR, domain,
    /// or list leg cannot grant a request its URL rules do not cover;
    /// uncovered hosts and hostless requests keep the full policy.
    pub fn url_projection(&self) -> Option<Policy> {
        if !self
            .layers
            .values()
            .any(|layer| layer.rules.iter().any(|rule| !rule.urls.is_empty()))
        {
            return None;
        }
        let mut scoped = self.clone();
        for layer in scoped.layers.values_mut() {
            layer.rules.retain(|rule| !rule.urls.is_empty());
            layer.lists.clear();
        }
        Some(scoped)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Rule {
        layer: Layer,
        index: usize,
        error: super::rule::RuleError,
    },
    Domain(super::pattern::PatternError),
    Cidr(super::cidr::CidrError),
    BadListReference(String),
    CeilingBelowProject(Layer),
    IngressAboveWorkspace(Layer),
    PublishInBundle,
    EnforcementBelowPolicy {
        layer: Layer,
        index: usize,
    },
    SuffixWildcard(String),
    TooManyPatterns(usize),
    UnexpandedProfiles(Vec<String>),
    InvertedTtlBounds {
        min: u64,
        max: u64,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule {
                layer,
                index,
                error,
            } => {
                write!(f, "{layer:?} rule {index}: {error}")
            }
            Self::Domain(error) => write!(f, "invalid domain pattern: {error}"),
            Self::Cidr(error) => write!(f, "invalid CIDR: {error}"),
            Self::BadListReference(reference) => {
                write!(f, "list reference must be name@version, got '{reference}'")
            }
            Self::CeilingBelowProject(layer) => {
                write!(f, "ceilings are system/project only, not {layer:?}")
            }
            Self::IngressAboveWorkspace(layer) => {
                write!(f, "ingress is workspace only, not {layer:?}")
            }
            Self::PublishInBundle => {
                write!(
                    f,
                    "'publish' belongs in the Enclavefile, not a policy bundle"
                )
            }
            Self::EnforcementBelowPolicy { layer, index } => write!(
                f,
                "{layer:?} rule {index}: enforcement override below the policy level"
            ),
            Self::SuffixWildcard(base) => {
                write!(f, "wildcard base '{base}' is at or above a public suffix")
            }
            Self::TooManyPatterns(count) => write!(
                f,
                "{count} inline patterns exceed the {MAX_INLINE_PATTERNS} limit"
            ),
            Self::UnexpandedProfiles(names) => write!(
                f,
                "profiles [{}] need daemon expansion; offline tools cannot compile them",
                names.join(", ")
            ),
            Self::InvertedTtlBounds { min, max } => {
                write!(f, "dns min_ttl_secs {min} exceeds max_ttl_secs {max}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::RawRule;

    fn admin() -> AdminFlags {
        AdminFlags {
            allow_suffix_wildcards: false,
        }
    }

    fn raw_rule(domains: &[&str]) -> RawRule {
        RawRule {
            id: None,
            action: Action::Allow,
            domains: domains.iter().map(|domain| domain.to_string()).collect(),
            urls: Vec::new(),
            cidrs: Vec::new(),
            ports: Vec::new(),
            protocol: None,
            methods: Vec::new(),
            enforcement: None,
            comment: None,
            expires_at: None,
            labels: BTreeMap::new(),
        }
    }

    fn layer_with_rules(rules: Vec<RawRule>) -> RawLayerDocument {
        RawLayerDocument {
            rules,
            ..RawLayerDocument::default()
        }
    }

    #[test]
    fn public_suffix_wildcards_reject_everywhere() {
        // The PSL guard covers URL hosts, ceilings, and list
        // exceptions, not just rule domains: a wildcard at or above
        // a public suffix is equally overbroad wherever it appears.
        let mut url_rule = raw_rule(&[]);
        url_rule.urls = vec!["https://*.com/admin".to_string()];
        assert!(matches!(
            LayerPolicy::parse(
                layer_with_rules(vec![url_rule]),
                Layer::Workspace,
                EnforcementLevel::Sni,
                admin(),
            ),
            Err(PolicyError::SuffixWildcard(_))
        ));
        let mut doc = layer_with_rules(Vec::new());
        doc.ceiling = Some(RawCeiling {
            domains: vec!["*.com".to_string()],
            cidrs: Vec::new(),
        });
        assert!(matches!(
            LayerPolicy::parse(doc, Layer::System, EnforcementLevel::Sni, admin()),
            Err(PolicyError::SuffixWildcard(_))
        ));
        let mut listed = layer_with_rules(Vec::new());
        listed.lists = vec![RawListReference {
            reference: "ads@1".to_string(),
            action: Action::Deny,
            exceptions: vec!["*.co.uk".to_string()],
            categories: Vec::new(),
        }];
        assert!(matches!(
            LayerPolicy::parse(listed, Layer::Workspace, EnforcementLevel::Sni, admin()),
            Err(PolicyError::SuffixWildcard(_))
        ));
        let mut ok_rule = raw_rule(&[]);
        ok_rule.urls = vec!["https://*.example.com/admin".to_string()];
        assert!(LayerPolicy::parse(
            layer_with_rules(vec![ok_rule]),
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin(),
        )
        .is_ok());
    }

    #[test]
    fn inverted_ttl_bounds_reject() {
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            LayerPolicy::parse(
                layer_with_rules(Vec::new()),
                Layer::Workspace,
                EnforcementLevel::Sni,
                admin(),
            )
            .unwrap(),
        );
        let dns = DnsPolicy {
            min_ttl_secs: Some(3600),
            max_ttl_secs: Some(30),
            ..DnsPolicy::default()
        };
        assert!(matches!(
            Policy::assemble(
                layers.clone(),
                Mode::Enforce,
                EnforcementLevel::Sni,
                dns,
                ResponsePolicy::default(),
                QuicPolicy::default(),
                TlsPolicy::default(),
            ),
            Err(PolicyError::InvertedTtlBounds { .. })
        ));
        let dns = DnsPolicy {
            min_ttl_secs: Some(60),
            ..DnsPolicy::default()
        };
        assert_eq!(dns.effective_min_ttl(), 60);
        assert_eq!(dns.effective_max_ttl(), DEFAULT_MAX_TTL_SECS);
        assert_eq!(
            DnsPolicy::default().effective_min_ttl(),
            DEFAULT_MIN_TTL_SECS
        );
    }

    fn assembled(rules: Vec<RawRule>) -> Policy {
        let layer = LayerPolicy::parse(
            layer_with_rules(rules),
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin(),
        )
        .unwrap();
        let mut layers = BTreeMap::new();
        layers.insert(Layer::Workspace, layer);
        Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap()
    }

    #[test]
    fn url_projection_keeps_only_url_rules_and_drops_lists() {
        let mut server = raw_rule(&["server.test"]);
        server.id = Some("server".to_string());
        server.cidrs = vec!["10.200.0.0/24".to_string()];
        let mut files = raw_rule(&[]);
        files.id = Some("files".to_string());
        files.urls = vec!["http://files.test/pub/**".to_string()];
        let policy = assembled(vec![server, files]);
        let scoped = policy.url_projection().expect("projection exists");
        let workspace = scoped.layers.get(&Layer::Workspace).unwrap();
        assert_eq!(workspace.rules.len(), 1);
        assert_eq!(workspace.rules[0].id, "files");
        assert!(workspace.lists.is_empty());
        // Mode, default, and builtins survive: the projection decides
        // like the full policy minus connection-level grant legs.
        assert_eq!(scoped.mode, Mode::Enforce);
        assert_eq!(scoped.effective_default(), policy.effective_default());

        let plain = assembled(vec![raw_rule(&["server.test"])]);
        assert!(plain.url_projection().is_none());
    }

    #[test]
    fn public_suffix_wildcards_reject() {
        let layer = layer_with_rules(vec![raw_rule(&["*.co.uk"])]);
        assert!(
            LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_err()
        );

        let layer = layer_with_rules(vec![raw_rule(&["**.github.io"])]);
        assert!(
            LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_err()
        );

        let layer = layer_with_rules(vec![raw_rule(&["*.example.co.uk"])]);
        assert!(
            LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).is_ok()
        );

        let admin_override = AdminFlags {
            allow_suffix_wildcards: true,
        };
        let layer = layer_with_rules(vec![raw_rule(&["*.co.uk"])]);
        assert!(LayerPolicy::parse(
            layer,
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin_override
        )
        .is_ok());
    }

    #[test]
    fn structural_rules_are_rejected() {
        let ceiling_layer = RawLayerDocument {
            ceiling: Some(RawCeiling::default()),
            ..RawLayerDocument::default()
        };
        assert!(LayerPolicy::parse(
            ceiling_layer,
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin()
        )
        .is_err());

        let mut rule = raw_rule(&["example.com"]);
        rule.enforcement = Some(EnforcementLevel::Ip);
        let override_layer = layer_with_rules(vec![rule]);
        assert!(LayerPolicy::parse(
            override_layer,
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin()
        )
        .is_err());

        let list_layer = RawLayerDocument {
            lists: vec![RawListReference {
                reference: "no-version-here".to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories: Vec::new(),
            }],
            ..RawLayerDocument::default()
        };
        assert!(
            LayerPolicy::parse(list_layer, Layer::Workspace, EnforcementLevel::Sni, admin())
                .is_err()
        );
    }

    #[test]
    fn generated_ids_and_effective_default() {
        let layer = RawLayerDocument {
            default: Some(DefaultAction::Allow),
            rules: vec![raw_rule(&["example.com"])],
            ..RawLayerDocument::default()
        };
        let parsed =
            LayerPolicy::parse(layer, Layer::Workspace, EnforcementLevel::Sni, admin()).unwrap();
        assert_eq!(parsed.rules[0].id, "rule-0");

        let mut layers = BTreeMap::new();
        layers.insert(Layer::Workspace, parsed);
        let policy = Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap();
        assert_eq!(policy.effective_default(), DefaultAction::Allow);

        let empty = Policy::assemble(
            BTreeMap::new(),
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap();
        assert_eq!(empty.effective_default(), DefaultAction::Deny);
    }

    fn ingress(allow_from: &[&str], deny_from: &[&str]) -> IngressPolicy {
        IngressPolicy::parse(RawIngressPolicy {
            allow_from: allow_from.iter().map(|cidr| cidr.to_string()).collect(),
            deny_from: deny_from.iter().map(|cidr| cidr.to_string()).collect(),
            publish: Vec::new(),
        })
        .expect("valid ingress")
    }

    #[test]
    fn ingress_deny_wins_allow_list_admits_members_empty_admits() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "10.9.8.7".parse().unwrap();
        assert!(ingress(&[], &[]).admits(loopback));
        assert!(ingress(&["127.0.0.0/8"], &[]).admits(loopback));
        assert!(!ingress(&["127.0.0.0/8"], &[]).admits(lan));
        assert!(!ingress(&[], &["127.0.0.1/32"]).admits(loopback));
        assert!(ingress(&[], &["127.0.0.1/32"]).admits(lan));
        // An explicit deny beats a covering allow.
        assert!(!ingress(&["127.0.0.0/8"], &["127.0.0.1"]).admits(loopback));
    }

    #[test]
    fn ingress_rejects_unparsable_cidrs() {
        let raw = RawIngressPolicy {
            allow_from: vec!["999.0.0.0/8".to_string()],
            deny_from: Vec::new(),
            publish: Vec::new(),
        };
        assert!(matches!(
            IngressPolicy::parse(raw),
            Err(PolicyError::Cidr(_))
        ));
    }

    #[test]
    fn ingress_rejects_enclavefile_publish_in_bundles() {
        let raw = RawIngressPolicy {
            allow_from: Vec::new(),
            deny_from: Vec::new(),
            publish: vec!["127.0.0.1:3001:3000/tcp".to_string()],
        };
        assert_eq!(
            IngressPolicy::parse(raw).unwrap_err(),
            PolicyError::PublishInBundle
        );
    }

    #[test]
    fn tls_actions_fall_back_to_the_policy_default() {
        let plain = TlsPolicy::default();
        assert!(plain.is_default());
        assert_eq!(
            plain.resolve_idle_timeout(),
            std::time::Duration::from_secs(900)
        );
        let zero = TlsPolicy {
            idle_timeout_secs: Some(0),
            ..TlsPolicy::default()
        };
        assert_eq!(
            zero.resolve_idle_timeout(),
            std::time::Duration::from_secs(1)
        );
        let huge = TlsPolicy {
            idle_timeout_secs: Some(u64::MAX),
            ..TlsPolicy::default()
        };
        assert_eq!(
            huge.resolve_idle_timeout(),
            std::time::Duration::from_secs(86_400)
        );
        assert_eq!(
            plain.resolve_mismatch(DefaultAction::Deny),
            MismatchAction::Deny
        );
        assert_eq!(
            plain.resolve_mismatch(DefaultAction::Allow),
            MismatchAction::Log
        );
        assert_eq!(
            plain.resolve_unknown(DefaultAction::Deny),
            UnknownProtocol::Deny
        );
        assert_eq!(
            plain.resolve_unknown(DefaultAction::Allow),
            UnknownProtocol::Allow
        );
        let explicit = TlsPolicy {
            mismatch_action: Some(MismatchAction::Log),
            unknown_protocol: Some(UnknownProtocol::Allow),
            ..TlsPolicy::default()
        };
        assert!(!explicit.is_default());
        assert_eq!(
            explicit.resolve_mismatch(DefaultAction::Deny),
            MismatchAction::Log
        );
        assert_eq!(
            explicit.resolve_unknown(DefaultAction::Deny),
            UnknownProtocol::Allow
        );
    }

    #[test]
    fn ingress_above_the_workspace_layer_rejects() {
        let layer = RawLayerDocument {
            ingress: RawIngressPolicy {
                allow_from: vec!["10.0.0.0/8".to_string()],
                deny_from: Vec::new(),
                publish: Vec::new(),
            },
            ..RawLayerDocument::default()
        };
        let error =
            LayerPolicy::parse(layer, Layer::System, EnforcementLevel::Sni, admin()).unwrap_err();
        assert!(matches!(
            error,
            PolicyError::IngressAboveWorkspace(Layer::System)
        ));
        let bare = RawLayerDocument::default();
        assert!(LayerPolicy::parse(bare, Layer::System, EnforcementLevel::Sni, admin()).is_ok());
    }
}
