//! Domain-name normalization (PRD 8.3).
//!
//! Lowercase, strip one trailing dot, IDNA 2008 (UTS #46, non-transitional)
//! to punycode, then strict label checks. Underscores are allowed anywhere
//! (service records such as `_dmarc`); leading and trailing hyphens are not.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong,
    EmptyLabel,
    LabelTooLong(String),
    BadLabelChar { label: String, byte: u8 },
    LeadingTrailingHyphen(String),
    Idna(String),
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "domain name is empty"),
            Self::TooLong => write!(f, "domain name exceeds 253 bytes"),
            Self::EmptyLabel => write!(f, "domain name has an empty label"),
            Self::LabelTooLong(label) => {
                write!(f, "label '{label}' exceeds 63 bytes")
            }
            Self::BadLabelChar { label, byte } => {
                write!(f, "label '{label}' has invalid byte 0x{byte:02x}")
            }
            Self::LeadingTrailingHyphen(label) => {
                write!(f, "label '{label}' must not start or end with '-'")
            }
            Self::Idna(detail) => write!(f, "invalid internationalized name: {detail}"),
        }
    }
}

impl std::error::Error for NameError {}

/// A domain name that passed [`normalize_name`].
///
/// Matching code takes this type instead of `&str` so an unvalidated name
/// can never silently fail to match a deny rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NormalizedName(String);

impl NormalizedName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.0.split('.')
    }
}

impl fmt::Display for NormalizedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn normalize_name(input: &str) -> Result<NormalizedName, NameError> {
    let without_dot = input.strip_suffix('.').unwrap_or(input);
    if without_dot.is_empty() {
        return Err(NameError::Empty);
    }
    let ascii =
        idna::domain_to_ascii(without_dot).map_err(|error| NameError::Idna(error.to_string()))?;
    if ascii.is_empty() {
        return Err(NameError::Empty);
    }
    if ascii.len() > 253 {
        return Err(NameError::TooLong);
    }
    for label in ascii.split('.') {
        check_label(label)?;
    }
    Ok(NormalizedName(ascii))
}

fn check_label(label: &str) -> Result<(), NameError> {
    if label.is_empty() {
        return Err(NameError::EmptyLabel);
    }
    if label.len() > 63 {
        return Err(NameError::LabelTooLong(label.to_string()));
    }
    for byte in label.bytes() {
        if !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
            return Err(NameError::BadLabelChar {
                label: label.to_string(),
                byte,
            });
        }
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(NameError::LeadingTrailingHyphen(label.to_string()));
    }
    Ok(())
}

/// True when any label mixes letters from more than one Unicode script.
///
/// Characters with the Common or Inherited scripts (digits, marks, `_`, `-`)
/// are neutral and ignored, following the spirit of UTS #39: `münchen` is
/// one script, while `раypal` (Cyrillic а + Latin) is two.
pub fn has_mixed_script_label(input: &str) -> bool {
    use unicode_script::{Script, UnicodeScript};

    input.split('.').any(|label| {
        let mut scripts = Vec::new();
        for script in label
            .chars()
            .map(|c| c.script())
            .filter(|script| !matches!(script, Script::Common | Script::Inherited))
        {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
        scripts.len() > 1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appendix_c_normalizations() {
        assert_eq!(
            normalize_name("Example.COM.").unwrap().as_str(),
            "example.com"
        );
        assert_eq!(
            normalize_name("münchen.example").unwrap().as_str(),
            "xn--mnchen-3ya.example"
        );
    }

    #[test]
    fn underscores_are_allowed_for_service_records() {
        assert_eq!(
            normalize_name("_dmarc.example.com").unwrap().as_str(),
            "_dmarc.example.com"
        );
    }

    #[test]
    fn invalid_names_are_rejected() {
        assert!(normalize_name("").is_err());
        assert!(normalize_name(".").is_err());
        assert!(normalize_name("example.com..").is_err());
        assert!(normalize_name("exa..com").is_err());
        assert!(normalize_name(&"a.".repeat(200)).is_err());
        assert!(normalize_name(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(normalize_name("-bad.example").is_err());
        assert!(normalize_name("bad-.example").is_err());
        assert!(normalize_name("white space.example").is_err());
    }

    #[test]
    fn mixed_script_detection() {
        assert!(has_mixed_script_label("раypal.com"));
        assert!(!has_mixed_script_label("paypal.com"));
        assert!(!has_mixed_script_label("münchen.example"));
    }
}
