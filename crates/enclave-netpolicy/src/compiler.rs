//! Policy compiler (N0.2): validation, tier classification, compile report.
//!
//! [`compile`] takes raw layer documents plus policy settings and produces
//! a validated [`Policy`], a per-rule tier classification with honest blind
//! spots, and a stable digest. Failures reject the whole bundle; nothing
//! partially applies.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::decide::Tier;
use super::name::has_mixed_script_label;
use super::pattern::DomainPattern;
use super::policy::{
    AdminFlags, Ceiling, DnsPolicy, Layer, LayerPolicy, Mode, Policy, PolicyError, QuicPolicy,
    RawLayerDocument, ResponsePolicy, TlsPolicy,
};
use super::rule::{EnforcementLevel, RawRule, Rule};
use super::url::Scheme;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawPolicyBundle {
    pub layers: BTreeMap<Layer, RawLayerDocument>,
    pub mode: Mode,
    pub enforcement: EnforcementLevel,
    #[serde(default)]
    pub dns: DnsPolicy,
    #[serde(default)]
    pub response: ResponsePolicy,
    #[serde(default)]
    pub quic: QuicPolicy,
    #[serde(default, skip_serializing_if = "TlsPolicy::is_default")]
    pub tls: TlsPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HostMode {
    SniSplice,
    UrlMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostReport {
    pub pattern: String,
    pub mode: HostMode,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleReport {
    pub id: String,
    pub layer: Layer,
    pub action: String,
    pub tier: Tier,
    pub blind_spots: Vec<String>,
    /// True when the rule already expired at compile time (it matches
    /// nothing; kept in the report so `show --effective` can say so).
    #[serde(default)]
    pub expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompileReport {
    pub diagnostics: Vec<Diagnostic>,
    pub rules: Vec<RuleReport>,
    pub hosts: Vec<HostReport>,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    pub policy: Policy,
    pub report: CompileReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    Policy(PolicyError),
    CeilingExceeded {
        layer: Layer,
        rule: String,
        ceiling: Layer,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(error) => write!(f, "{error}"),
            Self::CeilingExceeded {
                layer,
                rule,
                ceiling,
            } => write!(
                f,
                "{layer:?} rule '{rule}' allows beyond the {ceiling:?} ceiling"
            ),
        }
    }
}

impl std::error::Error for CompileError {}

pub fn compile(bundle: RawPolicyBundle, admin: AdminFlags) -> Result<CompiledPolicy, CompileError> {
    let mut layers = BTreeMap::new();
    for (layer, raw) in &bundle.layers {
        layers.insert(
            *layer,
            LayerPolicy::parse(raw.clone(), *layer, bundle.enforcement, admin)
                .map_err(CompileError::Policy)?,
        );
    }
    let policy = Policy::assemble(
        layers,
        bundle.mode,
        bundle.enforcement,
        bundle.dns.clone(),
        bundle.response,
        bundle.quic,
        bundle.tls.clone(),
    )
    .map_err(CompileError::Policy)?;
    check_ceilings(&policy)?;
    let mut report = CompileReport {
        diagnostics: Vec::new(),
        rules: Vec::new(),
        hosts: Vec::new(),
        digest: String::new(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(u64::MAX);
    for raw_doc in bundle.layers.values() {
        for (index, raw_rule) in raw_doc.rules.iter().enumerate() {
            let id = raw_rule
                .id
                .clone()
                .unwrap_or_else(|| format!("rule-{index}"));
            report
                .diagnostics
                .extend(raw_rule_diagnostics(raw_rule, &id));
        }
    }
    for (layer, layer_policy) in &policy.layers {
        for rule in &layer_policy.rules {
            report.diagnostics.extend(rule_diagnostics(rule, now));
            report
                .rules
                .push(classify_rule(*layer, rule, policy.enforcement, now));
        }
        for list in &layer_policy.lists {
            if ceiling_exists_above(&policy, *layer) {
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "list-ceiling-unverified".to_string(),
                    message: format!(
                        "list '{}' is not checked against ceilings at compile time; the decision engine re-checks at runtime",
                        list.reference
                    ),
                    rule: None,
                });
            }
        }
    }
    report.hosts = host_modes(&policy, &mut report.diagnostics);
    report.digest = digest_bundle(&bundle);
    report
        .rules
        .sort_by(|a, b| (&a.layer, &a.id).cmp(&(&b.layer, &b.id)));
    report.hosts.sort_by(|a, b| a.pattern.cmp(&b.pattern));
    Ok(CompiledPolicy { policy, report })
}

fn rule_diagnostics(rule: &Rule, now: u64) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    if !rule.is_live(now) {
        diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            code: "rule-expired".to_string(),
            message: format!(
                "rule '{}' expired at {}; it matches nothing until the stamp moves",
                rule.id,
                rule.expires_at.as_deref().unwrap_or("?"),
            ),
            rule: Some(rule.id.clone()),
        });
    }
    diagnostics
}

fn raw_rule_diagnostics(raw: &RawRule, id: &str) -> Vec<Diagnostic> {
    // Runs on raw text: compiled patterns hold punycode, where the
    // script mixing this warns about is no longer visible.
    let mut diagnostics = Vec::new();
    for domain in &raw.domains {
        if has_mixed_script_label(strip_pattern_prefix(domain)) {
            diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code: "mixed-script".to_string(),
                message: format!(
                    "pattern '{domain}' mixes Unicode scripts; confirm this spelling is intended",
                ),
                rule: Some(id.to_string()),
            });
        }
    }
    diagnostics
}

fn classify_rule(layer: Layer, rule: &Rule, floor: EnforcementLevel, now: u64) -> RuleReport {
    let mut required = floor;
    for url in &rule.urls {
        if matches!(url.scheme, Scheme::Https | Scheme::Any) {
            required = required.max(EnforcementLevel::Url);
        } else {
            required = required.max(EnforcementLevel::Sni);
        }
    }
    if !rule.methods.is_empty() {
        required = required.max(EnforcementLevel::Url);
    }
    if let Some(override_level) = rule.enforcement {
        required = required.max(override_level);
    }
    let tier = match required {
        EnforcementLevel::Ip => Tier::T1,
        EnforcementLevel::Sni => Tier::T3,
        EnforcementLevel::Url => Tier::T4,
    };
    RuleReport {
        id: rule.id.clone(),
        layer,
        action: format!("{:?}", rule.action).to_lowercase(),
        tier,
        blind_spots: blind_spots(required, rule),
        expired: !rule.is_live(now),
    }
}

fn blind_spots(level: EnforcementLevel, rule: &Rule) -> Vec<String> {
    let mut spots = Vec::new();
    let has_domains = !rule.domains.is_empty();
    match level {
        EnforcementLevel::Ip if has_domains => spots.push(
            "shared-IP: co-hosted domains are reachable at the packet layer; use sni or url"
                .to_string(),
        ),
        EnforcementLevel::Sni if has_domains => {
            spots.push("ECH hides the host; policy fails closed on ECH".to_string());
            spots.push("non-TLS traffic on shared IPs is enforced at IP level only".to_string());
        }
        EnforcementLevel::Url => {
            spots.push("intercepted: clients that pin certificates will fail".to_string())
        }
        _ => {}
    }
    spots
}

fn host_modes(policy: &Policy, diagnostics: &mut Vec<Diagnostic>) -> Vec<HostReport> {
    let mut hosts: BTreeMap<String, (HostMode, Vec<String>)> = BTreeMap::new();
    for layer_policy in policy.layers.values() {
        for rule in &layer_policy.rules {
            for url in &rule.urls {
                let mode = if matches!(url.scheme, Scheme::Https | Scheme::Any) {
                    HostMode::UrlMode
                } else {
                    HostMode::SniSplice
                };
                // Keyed by full pattern: keying by base merges
                // `example.com` and `*.example.com` into one entry
                // that names neither truthfully.
                let entry = hosts
                    .entry(url.host.to_string())
                    .or_insert((HostMode::SniSplice, Vec::new()));
                if matches!(mode, HostMode::UrlMode) {
                    entry.0 = HostMode::UrlMode;
                }
                if !entry.1.contains(&rule.id) {
                    entry.1.push(rule.id.clone());
                }
            }
            for pattern in &rule.domains {
                let entry = hosts
                    .entry(pattern.to_string())
                    .or_insert((HostMode::SniSplice, Vec::new()));
                if !entry.1.contains(&rule.id) {
                    entry.1.push(rule.id.clone());
                }
            }
        }
    }
    let intercepted: Vec<String> = hosts
        .iter()
        .filter(|(_, (mode, _))| matches!(mode, HostMode::UrlMode))
        .map(|(pattern, _)| pattern.clone())
        .collect();
    for (pattern, (mode, _)) in &hosts {
        if matches!(mode, HostMode::SniSplice)
            && intercepted
                .iter()
                .any(|other| bases_overlap(other, pattern))
        {
            diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                code: "host-overlap".to_string(),
                message: format!(
                    "host '{pattern}' overlaps an intercepted host; matching connections are intercepted"
                ),
                rule: None,
            });
        }
    }
    for host in &intercepted {
        diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            code: "intercepted-host".to_string(),
            message: format!("{host} is intercepted; clients that pin certificates will fail"),
            rule: None,
        });
    }
    hosts
        .into_iter()
        .map(|(pattern, (mode, mut rules))| {
            rules.sort();
            HostReport {
                pattern,
                mode,
                rules,
            }
        })
        .collect()
}

fn strip_pattern_prefix(pattern: &str) -> &str {
    pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix("**."))
        .unwrap_or(pattern)
}

fn bases_overlap(a: &str, b: &str) -> bool {
    // Host keys carry wildcard prefixes; overlap compares bases.
    let (a, b) = (strip_pattern_prefix(a), strip_pattern_prefix(b));
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

fn ceiling_exists_above(policy: &Policy, layer: Layer) -> bool {
    policy
        .layers
        .iter()
        .any(|(other, policy)| *other < layer && policy.ceiling.is_some())
}

fn check_ceilings(policy: &Policy) -> Result<(), CompileError> {
    for (layer, layer_policy) in &policy.layers {
        for rule in &layer_policy.rules {
            if rule.action != super::rule::Action::Allow {
                continue;
            }
            for (ceiling_layer, ceiling_policy) in &policy.layers {
                if *ceiling_layer >= *layer {
                    continue;
                }
                let Some(ceiling) = ceiling_policy.ceiling.as_ref() else {
                    continue;
                };
                if !within_ceiling(rule, ceiling) {
                    return Err(CompileError::CeilingExceeded {
                        layer: *layer,
                        rule: rule.id.clone(),
                        ceiling: *ceiling_layer,
                    });
                }
            }
        }
    }
    Ok(())
}

fn within_ceiling(rule: &Rule, ceiling: &Ceiling) -> bool {
    rule.domains
        .iter()
        .all(|pattern| ceiling.domains.iter().any(|cap| covers(cap, pattern)))
        && rule
            .cidrs
            .iter()
            .all(|cidr| ceiling.cidrs.iter().any(|cap| cidr_contains(cap, cidr)))
        && rule.urls.iter().all(|url| {
            ceiling
                .domains
                .iter()
                .any(|cap| covers_host_pattern(cap, &url.host))
        })
}

fn covers(ceiling: &DomainPattern, rule: &DomainPattern) -> bool {
    covers_host_pattern(ceiling, rule)
}

fn covers_host_pattern(ceiling: &DomainPattern, rule: &DomainPattern) -> bool {
    use super::pattern::DomainPattern as P;
    let ceiling_base = ceiling.base().as_str();
    let rule_base = rule.base().as_str();
    let base_within = rule_base == ceiling_base || rule_base.ends_with(&format!(".{ceiling_base}"));
    match (ceiling, rule) {
        (P::Exact(_), P::Exact(_)) => rule_base == ceiling_base,
        (P::Exact(_), _) => false,
        (P::Subdomains(_), P::Exact(_)) => base_within && rule_base != ceiling_base,
        (P::Subdomains(_), _) => base_within,
        (P::ApexAndSubdomains(_), _) => base_within,
    }
}

fn cidr_contains(cap: &super::cidr::CidrRule, rule: &super::cidr::CidrRule) -> bool {
    cap.covers(rule)
}

fn digest_bundle(bundle: &RawPolicyBundle) -> String {
    use std::fmt::Write as _;
    let json = serde_json::to_string(bundle).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DefaultAction, Mode, RawIngressPolicy, RawLayerDocument};
    use crate::rule::RawRule;
    use std::collections::BTreeMap;

    fn bundle_with(rules: Vec<crate::rule::RawRule>) -> RawPolicyBundle {
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules,
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        RawPolicyBundle {
            layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Sni,
            dns: DnsPolicy::default(),
            response: ResponsePolicy::default(),
            quic: QuicPolicy::default(),
            tls: TlsPolicy::default(),
        }
    }

    fn raw_rule(id: &str, domains: &[&str]) -> crate::rule::RawRule {
        RawRule {
            id: Some(id.to_string()),
            action: crate::rule::Action::Allow,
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

    #[test]
    fn mixed_script_patterns_warn() {
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let compiled =
            compile(bundle_with(vec![raw_rule("spoof", &["раypal.com"])]), admin).unwrap();
        let warning = compiled
            .report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "mixed-script")
            .expect("mixed-script warning");
        assert_eq!(warning.rule.as_deref(), Some("spoof"));
        assert!(warning.message.contains("раypal.com"));
    }

    #[test]
    fn host_reports_keep_wildcard_prefixes() {
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let mut urls = raw_rule("web", &["example.com"]);
        urls.urls = vec!["https://*.example.com/app/**".to_string()];
        let compiled = compile(bundle_with(vec![urls]), admin).unwrap();
        let patterns: Vec<&str> = compiled
            .report
            .hosts
            .iter()
            .map(|host| host.pattern.as_str())
            .collect();
        assert!(patterns.contains(&"example.com"));
        assert!(patterns.contains(&"*.example.com"));
        let wildcard = compiled
            .report
            .hosts
            .iter()
            .find(|host| host.pattern == "*.example.com")
            .unwrap();
        assert_eq!(wildcard.mode, HostMode::UrlMode);
    }

    #[test]
    fn expired_rules_warn_and_flag_the_report() {
        let mut lapsed = raw_rule("lapsed", &["old.test"]);
        lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
        let live = raw_rule("live", &["new.test"]);
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let compiled = compile(bundle_with(vec![lapsed, live]), admin).unwrap();
        let warning = compiled
            .report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "rule-expired")
            .expect("expiry warning");
        assert_eq!(warning.severity, Severity::Warning);
        assert_eq!(warning.rule.as_deref(), Some("lapsed"));
        let flags: BTreeMap<&str, bool> = compiled
            .report
            .rules
            .iter()
            .map(|rule| (rule.id.as_str(), rule.expired))
            .collect();
        assert_eq!(flags.get("lapsed"), Some(&true));
        assert_eq!(flags.get("live"), Some(&false));
    }

    #[test]
    fn appendix_a_compiles_with_expected_modes() {
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let mut org = raw_rule("github-org", &[]);
        org.domains = Vec::new();
        org.urls = vec!["https://github.com/ayomidelog/**".to_string()];
        org.methods = vec!["GET".to_string()];
        let bundle = bundle_with(vec![raw_rule("npm", &["registry.npmjs.org"]), org]);
        let compiled = compile(bundle, admin).unwrap();
        let tiers: BTreeMap<&str, Tier> = compiled
            .report
            .rules
            .iter()
            .map(|rule| (rule.id.as_str(), rule.tier))
            .collect();
        assert_eq!(tiers["npm"], Tier::T3);
        assert_eq!(tiers["github-org"], Tier::T4);
        let modes: BTreeMap<&str, &HostMode> = compiled
            .report
            .hosts
            .iter()
            .map(|host| (host.pattern.as_str(), &host.mode))
            .collect();
        assert!(matches!(modes["github.com"], HostMode::UrlMode));
        assert!(matches!(modes["registry.npmjs.org"], HostMode::SniSplice));
        assert!(compiled.report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "intercepted-host" && diagnostic.message.contains("github.com")
        }));
        assert_eq!(compiled.report.digest.len(), 64);
    }

    #[test]
    fn ceiling_violations_are_rejected() {
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::System,
            RawLayerDocument {
                default: None,
                rules: Vec::new(),
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: Some(crate::policy::RawCeiling {
                    domains: vec!["**.example.com".to_string()],
                    cidrs: Vec::new(),
                }),
                ingress: RawIngressPolicy::default(),
            },
        );
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_rule("wide", &["**.other.org"])],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let bundle = RawPolicyBundle {
            layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Sni,
            dns: DnsPolicy::default(),
            response: ResponsePolicy::default(),
            quic: QuicPolicy::default(),
            tls: TlsPolicy::default(),
        };
        let error = compile(bundle, admin).unwrap_err();
        assert!(matches!(error, CompileError::CeilingExceeded { .. }));
    }
}
