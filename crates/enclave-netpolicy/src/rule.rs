//! Rule schema (PRD 8.2).
//!
//! A rule names at least one of `domains`, `urls`, `cidrs` (OR'd); the
//! port/protocol/method qualifiers apply to every matcher (AND). This
//! module owns the wire shape plus parsing into validated matchers;
//! [`crate::decide`] owns evaluation.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::cidr::{CidrError, CidrRule};
use super::pattern::{DomainPattern, PatternError};
use super::url::{UrlError, UrlPattern};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl Protocol {
    pub fn matches(self, request: Protocol) -> bool {
        matches!(self, Self::Any) || self == request
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementLevel {
    Ip,
    Sni,
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum PortSpec {
    Single(u16),
    Range(String),
}

fn parse_ports(specs: &[PortSpec]) -> Result<Vec<PortRange>, RuleError> {
    let mut ranges = Vec::with_capacity(specs.len());
    for spec in specs {
        match spec {
            PortSpec::Single(port) => ranges.push(PortRange {
                start: *port,
                end: *port,
            }),
            PortSpec::Range(text) => {
                let Some((start, end)) = text.split_once('-') else {
                    return Err(RuleError::BadPortRange(text.clone()));
                };
                let (start, end): (u16, u16) = match (start.parse(), end.parse()) {
                    (Ok(start), Ok(end)) if start <= end => (start, end),
                    _ => return Err(RuleError::BadPortRange(text.clone())),
                };
                ranges.push(PortRange { start, end });
            }
        }
    }
    Ok(ranges)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawRule {
    #[serde(default)]
    pub id: Option<String>,
    pub action: Action,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ports: Vec<PortSpecWire>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub enforcement: Option<EnforcementLevel>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Wire form of one port entry: a number or an `"a-b"` range string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PortSpecWire {
    Single(u16),
    Range(String),
}

/// A validated, match-ready rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub action: Action,
    pub domains: Vec<DomainPattern>,
    pub urls: Vec<UrlPattern>,
    pub cidrs: Vec<CidrRule>,
    pub ports: Vec<PortRange>,
    pub protocol: Option<Protocol>,
    pub methods: Vec<String>,
    pub enforcement: Option<EnforcementLevel>,
    pub comment: Option<String>,
    pub expires_at: Option<String>,
    pub labels: BTreeMap<String, String>,
}

impl Rule {
    pub fn parse(raw: RawRule, index: usize) -> Result<Self, RuleError> {
        if raw.domains.is_empty() && raw.urls.is_empty() && raw.cidrs.is_empty() {
            return Err(RuleError::NoMatchers);
        }
        if !raw.methods.is_empty() && raw.urls.is_empty() && raw.domains.is_empty() {
            return Err(RuleError::MethodsWithoutUrls);
        }
        let mut domains = Vec::with_capacity(raw.domains.len());
        for pattern in &raw.domains {
            domains.push(DomainPattern::parse(pattern).map_err(RuleError::Domain)?);
        }
        let mut urls = Vec::with_capacity(raw.urls.len());
        for pattern in &raw.urls {
            urls.push(UrlPattern::parse(pattern).map_err(RuleError::Url)?);
        }
        let mut cidrs = Vec::with_capacity(raw.cidrs.len());
        for cidr in &raw.cidrs {
            cidrs.push(CidrRule::parse(cidr).map_err(RuleError::Cidr)?);
        }
        let specs: Vec<PortSpec> = raw
            .ports
            .into_iter()
            .map(|spec| match spec {
                PortSpecWire::Single(port) => PortSpec::Single(port),
                PortSpecWire::Range(range) => PortSpec::Range(range),
            })
            .collect();
        let ports = parse_ports(&specs)?;
        let mut methods = Vec::with_capacity(raw.methods.len());
        for method in &raw.methods {
            methods.push(normalize_method(method)?);
        }
        let expires_at = match raw.expires_at {
            Some(stamp) => Some(normalize_expires_at(&stamp)?),
            None => None,
        };
        Ok(Self {
            id: raw.id.unwrap_or_else(|| format!("rule-{index}")),
            action: raw.action,
            domains,
            urls,
            cidrs,
            ports,
            protocol: raw.protocol,
            methods,
            enforcement: raw.enforcement,
            comment: raw.comment,
            expires_at,
            labels: raw.labels,
        })
    }

    pub fn has_url_conditions(&self) -> bool {
        !self.urls.is_empty() || !self.methods.is_empty()
    }

    /// Whether the rule matches at `now_unix`. Rules without an
    /// expiry never lapse; a rule expires when now reaches its stamp.
    /// Unparseable stamps fail closed (expired): parse normalizes, so
    /// these only arrive through hand-built policies.
    pub fn is_live(&self, now_unix: u64) -> bool {
        let Some(stamp) = self.expires_at.as_deref() else {
            return true;
        };
        chrono::DateTime::parse_from_rfc3339(stamp)
            .map(|when| when.timestamp().max(0) as u64)
            .is_ok_and(|until| now_unix < until)
    }

    /// Specificity rank for "most specific rule" reporting: URL rules beat
    /// domain rules beat CIDR rules; longer patterns win within a kind.
    pub fn specificity(&self) -> (u8, usize) {
        let kind = if !self.urls.is_empty() {
            3
        } else if !self.domains.is_empty() {
            2
        } else {
            1
        };
        let width: usize = self
            .domains
            .iter()
            .map(|pattern| pattern.base().as_str().len())
            .sum::<usize>()
            + self.urls.len() * 64;
        (kind, width)
    }
}

fn normalize_method(method: &str) -> Result<String, RuleError> {
    if method.is_empty()
        || !method.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(RuleError::BadMethod(method.to_string()));
    }
    Ok(method.to_ascii_uppercase())
}

fn normalize_expires_at(stamp: &str) -> Result<String, RuleError> {
    chrono::DateTime::parse_from_rfc3339(stamp)
        .map(|when| when.to_rfc3339())
        .map_err(|_| RuleError::BadExpiresAt(stamp.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    NoMatchers,
    MethodsWithoutUrls,
    Domain(PatternError),
    Url(UrlError),
    Cidr(CidrError),
    BadPortRange(String),
    BadMethod(String),
    BadExpiresAt(String),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMatchers => write!(f, "rule needs at least one of domains, urls, cidrs"),
            Self::MethodsWithoutUrls => {
                write!(f, "methods need urls or domain matchers")
            }
            Self::Domain(error) => write!(f, "invalid domain pattern: {error}"),
            Self::Url(error) => write!(f, "invalid URL pattern: {error}"),
            Self::Cidr(error) => write!(f, "invalid CIDR: {error}"),
            Self::BadPortRange(range) => write!(f, "invalid port range '{range}'"),
            Self::BadMethod(method) => write!(f, "invalid HTTP method '{method}'"),
            Self::BadExpiresAt(stamp) => {
                write!(f, "expires_at must be RFC 3339, got '{stamp}'")
            }
        }
    }
}

impl std::error::Error for RuleError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(action: Action) -> RawRule {
        RawRule {
            id: Some("r1".to_string()),
            action,
            domains: Vec::new(),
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

    #[test]
    fn appendix_a_rules_parse() {
        let mut registries = raw(Action::Allow);
        registries.domains = vec!["registry.npmjs.org".into(), "*.npmjs.org".into()];
        registries.ports = vec![PortSpecWire::Single(443)];
        let rule = Rule::parse(registries, 0).unwrap();
        assert_eq!(rule.domains.len(), 2);
        assert_eq!(
            rule.ports,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );

        let mut org = raw(Action::Allow);
        org.urls = vec!["https://github.com/ayomidelog/**".into()];
        org.methods = vec!["GET".into(), "HEAD".into()];
        let rule = Rule::parse(org, 1).unwrap();
        assert!(rule.has_url_conditions());
    }

    #[test]
    fn invalid_rules_are_rejected() {
        assert!(Rule::parse(raw(Action::Allow), 0).is_err());

        let mut methods_only = raw(Action::Allow);
        methods_only.cidrs = vec!["10.0.0.0/8".into()];
        methods_only.methods = vec!["GET".into()];
        assert!(Rule::parse(methods_only, 0).is_err());

        let mut bad_range = raw(Action::Deny);
        bad_range.cidrs = vec!["10.0.0.0/8".into()];
        bad_range.ports = vec![PortSpecWire::Range("9000-8000".into())];
        assert!(Rule::parse(bad_range, 0).is_err());

        let mut bad_method = raw(Action::Allow);
        bad_method.urls = vec!["https://example.com/**".into()];
        bad_method.methods = vec!["GE T".into()];
        assert!(Rule::parse(bad_method, 0).is_err());

        let mut bad_expiry = raw(Action::Allow);
        bad_expiry.domains = vec!["example.com".into()];
        bad_expiry.expires_at = Some("next Tuesday".into());
        assert!(Rule::parse(bad_expiry, 0).is_err());
    }

    #[test]
    fn missing_ids_are_generated_and_methods_uppercased() {
        let mut rule = raw(Action::Allow);
        rule.id = None;
        rule.urls = vec!["https://example.com/**".into()];
        rule.methods = vec!["get".into()];
        rule.expires_at = Some("2026-12-05T00:00:00+00:00".into());
        let rule = Rule::parse(rule, 7).unwrap();
        assert_eq!(rule.id, "rule-7");
        assert_eq!(rule.methods, vec!["GET".to_string()]);
        assert_eq!(rule.expires_at.unwrap(), "2026-12-05T00:00:00+00:00");
    }
}
