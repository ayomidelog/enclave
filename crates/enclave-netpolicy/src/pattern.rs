//! Domain pattern grammar (PRD 8.3).
//!
//! Three forms: `example.com` (exact), `*.example.com` (subdomains at any
//! depth, not the apex), `**.example.com` (apex and all subdomains).
//! Partial-label wildcards (`sub*.example.com`) and a bare `*` are rejected.

use std::fmt;

use super::name::{normalize_name, NormalizedName};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    Exact(NormalizedName),
    Subdomains(NormalizedName),
    ApexAndSubdomains(NormalizedName),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    Empty,
    BareWildcard,
    PartialWildcard(String),
    MisplacedWildcard(String),
    EmptyBase,
    Name(super::name::NameError),
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "domain pattern is empty"),
            Self::BareWildcard => write!(f, "bare '*' is not a domain pattern"),
            Self::PartialWildcard(pattern) => write!(
                f,
                "partial-label wildcard in '{pattern}': only leading '*.', '**.' are allowed"
            ),
            Self::MisplacedWildcard(pattern) => {
                write!(f, "wildcard must lead the pattern in '{pattern}'")
            }
            Self::EmptyBase => write!(f, "wildcard pattern has an empty base domain"),
            Self::Name(error) => write!(f, "invalid base domain: {error}"),
        }
    }
}

impl std::error::Error for PatternError {}

impl DomainPattern {
    pub fn parse(input: &str) -> Result<Self, PatternError> {
        if input.is_empty() {
            return Err(PatternError::Empty);
        }
        if input == "*" {
            return Err(PatternError::BareWildcard);
        }
        if let Some(base) = input.strip_prefix("**.") {
            return Self::with_base(base, Self::ApexAndSubdomains, input);
        }
        if let Some(base) = input.strip_prefix("*.") {
            return Self::with_base(base, Self::Subdomains, input);
        }
        if input.contains('*') {
            if input.starts_with('*') {
                return Err(PatternError::PartialWildcard(input.to_string()));
            }
            return Err(PatternError::MisplacedWildcard(input.to_string()));
        }
        let base = normalize_name(input).map_err(PatternError::Name)?;
        Ok(Self::Exact(base))
    }

    fn with_base(
        base: &str,
        build: fn(NormalizedName) -> Self,
        input: &str,
    ) -> Result<Self, PatternError> {
        if base.is_empty() {
            return Err(PatternError::EmptyBase);
        }
        if base.contains('*') {
            return Err(PatternError::MisplacedWildcard(input.to_string()));
        }
        let base = normalize_name(base).map_err(PatternError::Name)?;
        Ok(build(base))
    }

    pub fn base(&self) -> &NormalizedName {
        match self {
            Self::Exact(base) | Self::Subdomains(base) | Self::ApexAndSubdomains(base) => base,
        }
    }

    pub fn matches(&self, name: &NormalizedName) -> bool {
        let base = self.base().as_str();
        let name = name.as_str();
        match self {
            Self::Exact(_) => name == base,
            Self::Subdomains(_) => is_proper_subdomain(name, base),
            Self::ApexAndSubdomains(_) => name == base || is_proper_subdomain(name, base),
        }
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(base) => write!(f, "{base}"),
            Self::Subdomains(base) => write!(f, "*.{base}"),
            Self::ApexAndSubdomains(base) => write!(f, "**.{}", base),
        }
    }
}

fn is_proper_subdomain(name: &str, base: &str) -> bool {
    name.len() > base.len()
        && name.ends_with(base)
        && name.as_bytes()[name.len() - base.len() - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(input: &str) -> NormalizedName {
        normalize_name(input).unwrap()
    }

    #[test]
    fn grammar_table() {
        let exact = DomainPattern::parse("example.com").unwrap();
        assert!(exact.matches(&normalized("example.com")));
        assert!(exact.matches(&normalized("EXAMPLE.com.")));
        assert!(!exact.matches(&normalized("www.example.com")));

        let sub = DomainPattern::parse("*.example.com").unwrap();
        assert!(sub.matches(&normalized("a.example.com")));
        assert!(sub.matches(&normalized("a.b.example.com")));
        assert!(!sub.matches(&normalized("example.com")));
        assert!(!sub.matches(&normalized("other.com")));

        let both = DomainPattern::parse("**.example.com").unwrap();
        assert!(both.matches(&normalized("example.com")));
        assert!(both.matches(&normalized("a.b.example.com")));
        assert!(!both.matches(&normalized("example.com.evil.com")));
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        assert!(DomainPattern::parse("").is_err());
        assert!(DomainPattern::parse("*").is_err());
        assert!(DomainPattern::parse("sub*.example.com").is_err());
        assert!(DomainPattern::parse("*.").is_err());
        assert!(DomainPattern::parse("**.").is_err());
        assert!(DomainPattern::parse("example.*.com").is_err());
        assert!(DomainPattern::parse("*.*.example.com").is_err());
        assert!(DomainPattern::parse("exa..com").is_err());
    }

    #[test]
    fn suffix_boundary_does_not_bleed() {
        let sub = DomainPattern::parse("*.example.com").unwrap();
        assert!(!sub.matches(&normalized("notexample.com")));
        assert!(!sub.matches(&normalized("example.com")));
    }
}
