//! Public-suffix boundary (PRD 8.3).
//!
//! A wildcard whose base is at or above a public suffix (`*.com`) would hand
//! one rule the whole suffix, so the compiler rejects it unless an admin
//! allows suffix wildcards. Private-suffix hosts (`github.io`, `pages.dev`)
//! are different tenants per subdomain and are treated the same way.

use super::name::NormalizedName;

/// Multi-tenant hosts the PRD names as private suffixes, guaranteed even if
/// the embedded public-suffix data ever stops carrying them.
const PRIVATE_SUFFIX_FLOOR: &[&str] = &["github.io", "pages.dev"];

pub fn is_public_suffix(name: &NormalizedName) -> bool {
    let ascii = name.as_str();
    if PRIVATE_SUFFIX_FLOOR.contains(&ascii) {
        return true;
    }
    psl::suffix(ascii.as_bytes()).is_some_and(|suffix| suffix.as_bytes().len() == ascii.len())
}

/// The registrable domain (effective TLD plus one label), or `None` when the
/// name is itself a public suffix or has no registrable part.
pub fn registrable_domain(name: &NormalizedName) -> Option<&str> {
    let ascii = name.as_str();
    if PRIVATE_SUFFIX_FLOOR.contains(&ascii) {
        return None;
    }
    psl::domain(ascii.as_bytes())
        .and_then(|domain| std::str::from_utf8(domain.as_bytes()).ok())
        .filter(|domain| !domain.is_empty())
}

/// Whether a wildcard may use `base`: any base when the admin allows suffix
/// wildcards, otherwise only bases below a public suffix.
pub fn wildcard_base_permitted(base: &NormalizedName, allow_suffix_wildcards: bool) -> bool {
    allow_suffix_wildcards || !is_public_suffix(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::normalize_name;

    fn normalized(input: &str) -> NormalizedName {
        normalize_name(input).unwrap()
    }

    #[test]
    fn public_suffixes_are_detected() {
        assert!(is_public_suffix(&normalized("com")));
        assert!(is_public_suffix(&normalized("co.uk")));
        assert!(!is_public_suffix(&normalized("example.com")));
        assert!(!is_public_suffix(&normalized("example.co.uk")));
    }

    #[test]
    fn private_suffix_floor_holds() {
        assert!(is_public_suffix(&normalized("github.io")));
        assert!(is_public_suffix(&normalized("pages.dev")));
        assert!(!is_public_suffix(&normalized("user.github.io")));
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(
            registrable_domain(&normalized("www.example.co.uk")).unwrap(),
            "example.co.uk"
        );
        assert_eq!(
            registrable_domain(&normalized("example.com")).unwrap(),
            "example.com"
        );
        assert!(registrable_domain(&normalized("com")).is_none());
        assert!(registrable_domain(&normalized("github.io")).is_none());
    }

    #[test]
    fn wildcard_permission() {
        assert!(wildcard_base_permitted(&normalized("example.com"), false));
        assert!(!wildcard_base_permitted(&normalized("co.uk"), false));
        assert!(!wildcard_base_permitted(&normalized("github.io"), false));
        assert!(wildcard_base_permitted(&normalized("co.uk"), true));
    }
}
