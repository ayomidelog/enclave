use super::*;

/// An administrator's upper bound on how broad a workspace policy may be.
///
/// A ceiling never grants access; it only rejects policies broader than the
/// baseline, such as the open `internet` preset in a locked-down project.
/// The allow ceiling caps allow rules: every allow target must sit within
/// `allow_domains` (exact, `*.suffix`, or `**.suffix` for apex and below)
/// or `allow_cidrs`. Empty lists leave that family unconstrained.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct NetworkCeiling {
    #[serde(default)]
    pub denied_presets: Vec<String>,
    #[serde(default)]
    pub deny_default_allow: bool,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
}

impl NetworkCeiling {
    pub fn is_open(&self) -> bool {
        self.denied_presets.is_empty()
            && !self.deny_default_allow
            && self.allow_domains.is_empty()
            && self.allow_cidrs.is_empty()
    }

    /// Validate ceiling entries before storing: patterns must be
    /// well-formed and CIDRs must parse, or the setter refuses.
    pub fn validate(&self) -> Result<()> {
        for pattern in &self.allow_domains {
            ceiling_pattern(pattern).ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("invalid ceiling domain pattern '{pattern}'"),
                )
            })?;
        }
        for cidr in &self.allow_cidrs {
            enclave_netpolicy::cidr::CidrRule::parse(cidr).map_err(|error| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("invalid ceiling CIDR '{cidr}': {error}"),
                )
            })?;
        }
        Ok(())
    }

    pub fn check(&self, policy: &WorkspaceNetworkPolicy) -> Result<()> {
        if let Some(preset) = policy.preset.as_deref() {
            if self.denied_presets.iter().any(|denied| denied == preset) {
                return Err(crate::error::coded_detailed(
                    crate::error::ErrorCode::NetworkCeilingExceeded,
                    format!("network preset '{preset}' is forbidden by the project ceiling"),
                    serde_json::json!({ "preset": preset }),
                ));
            }
        }
        if self.deny_default_allow && policy.default == PolicyDefault::Allow {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkCeilingExceeded,
                "default-allow policies are forbidden by the project ceiling",
            ));
        }
        let caps: Vec<enclave_netpolicy::cidr::CidrRule> = self
            .allow_cidrs
            .iter()
            .filter_map(|cidr| enclave_netpolicy::cidr::CidrRule::parse(cidr).ok())
            .collect();
        for rule in &policy.egress {
            if rule.action != EgressAction::Allow {
                continue;
            }
            for target in &rule.to {
                if is_ceiling_ip_target(target) {
                    if !self.allow_cidrs.is_empty() && !cidr_within_any(target, &caps) {
                        return Err(ceiling_breach(target));
                    }
                } else if !self.allow_domains.is_empty()
                    && !self
                        .allow_domains
                        .iter()
                        .any(|cap| ceiling_covers(cap, target))
                {
                    return Err(ceiling_breach(target));
                }
            }
        }
        Ok(())
    }
}

fn ceiling_breach(target: &str) -> anyhow::Error {
    crate::error::coded_detailed(
        crate::error::ErrorCode::NetworkCeilingExceeded,
        format!("allow target '{target}' exceeds the project allow ceiling"),
        serde_json::json!({ "target": target }),
    )
}

/// Whether a legacy target is an IP literal or CIDR (otherwise a name).
fn is_ceiling_ip_target(target: &str) -> bool {
    target.contains('/') || IpAddr::from_str(target).is_ok()
}

/// Whether an IP/CIDR target sits within any ceiling CIDR. A literal
/// is a host route; an unparsable target never matches (validated
/// policies cannot carry one, so this fails closed).
fn cidr_within_any(target: &str, caps: &[enclave_netpolicy::cidr::CidrRule]) -> bool {
    use enclave_netpolicy::cidr::CidrRule;
    let rule = if target.contains('/') {
        CidrRule::parse(target).ok()
    } else {
        IpAddr::from_str(target).ok().and_then(|ip| {
            CidrRule::parse(&format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })).ok()
        })
    };
    let Some(rule) = rule else {
        return false;
    };
    caps.iter().any(|cap| cap.covers(&rule))
}

/// A parsed ceiling domain pattern: exact, strict-subdomain (`*.`),
/// or apex-and-below (`**.`).
enum CeilingPattern {
    Exact(String),
    Subdomains(String),
    ApexAndBelow(String),
}

/// Parse one ceiling domain entry. `None` means invalid.
fn ceiling_pattern(entry: &str) -> Option<CeilingPattern> {
    let entry = entry.trim().trim_end_matches('.').to_ascii_lowercase();
    if entry.is_empty() || entry.contains([' ', '/', ':']) {
        return None;
    }
    if let Some(base) = entry.strip_prefix("**.") {
        if valid_ceiling_base(base) {
            return Some(CeilingPattern::ApexAndBelow(base.to_string()));
        }
        return None;
    }
    if let Some(base) = entry.strip_prefix("*.") {
        if valid_ceiling_base(base) {
            return Some(CeilingPattern::Subdomains(base.to_string()));
        }
        return None;
    }
    if entry.contains('*') || !valid_ceiling_base(&entry) {
        return None;
    }
    Some(CeilingPattern::Exact(entry))
}

fn valid_ceiling_base(base: &str) -> bool {
    !base.is_empty()
        && base.len() <= 253
        && !base.contains('*')
        && base
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
}

/// Whether `name` equals `base` or sits below it.
fn name_within(name: &str, base: &str) -> bool {
    name == base || name.ends_with(&format!(".{base}"))
}

/// Whether a ceiling entry covers an allow target. Targets use the
/// same three forms; coverage is pattern subsumption, conservative
/// throughout: a wildcard target needs a ceiling that covers every
/// name the target covers.
fn ceiling_covers(ceiling: &str, target: &str) -> bool {
    let Some(cap) = ceiling_pattern(ceiling) else {
        return false;
    };
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    let (target_base, target_wild) = if let Some(base) = target.strip_prefix("**.") {
        (base, 2u8)
    } else if let Some(base) = target.strip_prefix("*.") {
        (base, 1u8)
    } else {
        (target.as_str(), 0u8)
    };
    match cap {
        CeilingPattern::Exact(base) => target_wild == 0 && target_base == base,
        // Strict subdomains: a `*.` target may equal the ceiling
        // (identical sets); exact and `**.` targets must sit strictly
        // below, since the ceiling excludes its own apex.
        CeilingPattern::Subdomains(base) => {
            name_within(target_base, &base) && (target_wild == 1 || target_base != base)
        }
        CeilingPattern::ApexAndBelow(base) => name_within(target_base, &base),
    }
}
