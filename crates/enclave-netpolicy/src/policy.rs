//! Policy documents and layers (PRD 8.1, 8.5).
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
        }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawListReference {
    #[serde(rename = "use")]
    pub reference: String,
    pub action: Action,
    #[serde(default)]
    pub exceptions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListReference {
    pub reference: String,
    pub action: Action,
    pub exceptions: Vec<DomainPattern>,
}

impl ListReference {
    pub fn parse(raw: RawListReference) -> Result<Self, PolicyError> {
        if raw.reference.is_empty() || !raw.reference.contains('@') {
            return Err(PolicyError::BadListReference(raw.reference));
        }
        let mut exceptions = Vec::with_capacity(raw.exceptions.len());
        for pattern in &raw.exceptions {
            exceptions.push(DomainPattern::parse(pattern).map_err(PolicyError::Domain)?);
        }
        Ok(Self {
            reference: raw.reference,
            action: raw.action,
            exceptions,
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
    pub fn parse(raw: RawCeiling) -> Result<Self, PolicyError> {
        let mut domains = Vec::with_capacity(raw.domains.len());
        for pattern in &raw.domains {
            domains.push(DomainPattern::parse(pattern).map_err(PolicyError::Domain)?);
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
pub struct RawLayerDocument {
    #[serde(default)]
    pub default: Option<DefaultAction>,
    #[serde(default)]
    pub rules: Vec<RawRule>,
    #[serde(default)]
    pub lists: Vec<RawListReference>,
    #[serde(default)]
    pub ceiling: Option<RawCeiling>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayerPolicy {
    pub default: Option<DefaultAction>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListReference>,
    pub ceiling: Option<Ceiling>,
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
        if raw.ceiling.is_some() && !matches!(layer, Layer::System | Layer::Project) {
            return Err(PolicyError::CeilingBelowProject(layer));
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
            rules.push(rule);
        }
        let mut lists = Vec::with_capacity(raw.lists.len());
        for raw_list in raw.lists {
            lists.push(ListReference::parse(raw_list)?);
        }
        let ceiling = raw
            .ceiling
            .map(Ceiling::parse)
            .transpose()?
            .filter(|ceiling| !ceiling.is_empty());
        Ok(Self {
            default: raw.default,
            rules,
            lists,
            ceiling,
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
}

impl Policy {
    pub fn assemble(
        layers: BTreeMap<Layer, LayerPolicy>,
        mode: Mode,
        enforcement: EnforcementLevel,
        dns: DnsPolicy,
        response: ResponsePolicy,
        quic: QuicPolicy,
    ) -> Result<Self, PolicyError> {
        let patterns: usize = layers.values().map(LayerPolicy::inline_pattern_count).sum();
        if patterns > MAX_INLINE_PATTERNS {
            return Err(PolicyError::TooManyPatterns(patterns));
        }
        Ok(Self {
            layers,
            mode,
            enforcement,
            dns,
            response,
            quic,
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
    EnforcementBelowPolicy {
        layer: Layer,
        index: usize,
    },
    SuffixWildcard(String),
    TooManyPatterns(usize),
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
    fn appendix_c_suffix_cases() {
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
        )
        .unwrap();
        assert_eq!(empty.effective_default(), DefaultAction::Deny);
    }
}
