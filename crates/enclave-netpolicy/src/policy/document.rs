use super::*;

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
        error: crate::rule::RuleError,
    },
    Domain(crate::pattern::PatternError),
    Cidr(crate::cidr::CidrError),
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
