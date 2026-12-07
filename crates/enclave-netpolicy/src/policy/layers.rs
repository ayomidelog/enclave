use super::*;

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

pub(crate) fn check_wildcard_safety(
    pattern: &DomainPattern,
    admin: AdminFlags,
) -> Result<(), PolicyError> {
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
