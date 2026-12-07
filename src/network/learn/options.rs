use super::*;

/// Candidate generation filter: which verdicts count as "the
/// workspace uses this name".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateVerdict {
    /// Every observed name, whatever its verdict.
    Any,
    Allow,
    Deny,
    WouldDeny,
}

impl GenerateVerdict {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "any" => Some(Self::Any),
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "would_deny" => Some(Self::WouldDeny),
            _ => None,
        }
    }

    pub(crate) fn hits(&self, observed: &ObservedName) -> u64 {
        match self {
            Self::Any => observed.hits,
            Self::Allow => observed.allowed,
            Self::Deny => observed.denied,
            Self::WouldDeny => observed.would_deny,
        }
    }
}

/// Rule derivation width: one rule per hostname (strictest), one
/// `**.registrable` per registrable domain (broader), or path-prefix
/// URL rules where interception data exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Granularity {
    #[default]
    Host,
    RegistrableDomain,
    UrlPrefix,
}

impl Granularity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "host" => Some(Self::Host),
            "registrable-domain" => Some(Self::RegistrableDomain),
            "url-prefix" => Some(Self::UrlPrefix),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::RegistrableDomain => "registrable-domain",
            Self::UrlPrefix => "url-prefix",
        }
    }
}

/// One loaded exclusion list: names it matches never generate rules.
pub struct ExcludeList {
    pub reference: String,
    pub(crate) snapshot: enclave_netpolicy::lists::Snapshot,
}

impl ExcludeList {
    pub(crate) fn matches(&self, name: &str) -> bool {
        enclave_netpolicy::name::normalize_name(name)
            .map(|normalized| self.snapshot.matches_name(&normalized, None))
            .unwrap_or(false)
    }
}

/// Candidate generation knobs: verdict filter, hit floor, output cap,
/// derivation width, sibling-merge threshold, and exclusion lists.
pub struct GenerateOptions<'a> {
    pub verdict: GenerateVerdict,
    pub min_hits: u64,
    pub top: usize,
    pub granularity: Granularity,
    /// Collapse sibling subdomains into `*.parent` once this many
    /// siblings qualify (host granularity only).
    pub merge: Option<usize>,
    pub exclude: &'a [ExcludeList],
}

impl Default for GenerateOptions<'_> {
    fn default() -> Self {
        Self {
            verdict: GenerateVerdict::Any,
            min_hits: 1,
            top: 100,
            granularity: Granularity::Host,
            merge: None,
            exclude: &[],
        }
    }
}

/// One name the output left out, and why.
pub(crate) struct Excluded {
    pub(crate) name: String,
    pub(crate) reason: String,
    pub(crate) list: Option<String>,
}
