//! Policy files: the flat authoring shape (PRD 8.1).
//!
//! Standalone policy files (TOML) and Enclavefile `[workspace.<name>.network]`
//! sections share one flat shape — `mode`, `default`, `[[rule]]`,
//! `[[list]]`, `[dns]`, `[response]`, `[quic]`, `[tls]`, `[ingress]` —
//! while the
//! bundle nests the same content under `layers.workspace`. This module is
//! the adapter both sides convert through, so the file and the Enclavefile
//! can never disagree about what a section means.
//!
//! A file may name a `preset` instead of inline content; the two are
//! mutually exclusive, and the preset's bundle is used wholesale. The
//! `publish` key belongs to the Enclavefile only: standalone conversion
//! rejects it, and the Enclavefile path takes it before converting.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::compiler::RawPolicyBundle;
use super::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
    RawListReference, ResponsePolicy, TlsPolicy,
};
use super::rule::{EnforcementLevel, RawRule};

/// One policy file, or one Enclavefile network section. Unknown keys
/// reject: a typo'd key silently ignored would enforce something other
/// than what the author wrote.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RawPolicyFile {
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub default: Option<DefaultAction>,
    #[serde(default)]
    pub enforcement: Option<EnforcementLevel>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub rule: Vec<RawRule>,
    #[serde(default)]
    pub list: Vec<RawListReference>,
    /// Named list profiles to include. `network set --file` expands
    /// these against the daemon store; portable files (enclavefiles,
    /// templates) and offline commands reject them instead.
    #[serde(default)]
    pub profile: Vec<String>,
    #[serde(default)]
    pub dns: DnsPolicy,
    #[serde(default)]
    pub response: ResponsePolicy,
    #[serde(default)]
    pub quic: QuicPolicy,
    #[serde(default)]
    pub tls: TlsPolicy,
    #[serde(default)]
    pub ingress: RawIngressPolicy,
}

/// Preset provenance for a file that named one: the bundle came from the
/// preset wholesale, stamped with the content version it resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetProvenance {
    pub name: String,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyFileError {
    MissingMode,
    PresetWithContent(String),
    UnknownPreset(String, Vec<String>),
    PublishInStandaloneFile,
}

impl fmt::Display for PolicyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMode => write!(f, "policy file needs 'mode' (enforce, monitor, or learn)"),
            Self::PresetWithContent(name) => write!(
                f,
                "preset '{name}' cannot combine with inline rules or settings; use one or the other"
            ),
            Self::UnknownPreset(name, known) => {
                write!(
                    f,
                    "unknown preset '{name}'; known presets: {}",
                    known.join(", ")
                )
            }
            Self::PublishInStandaloneFile => write!(
                f,
                "'publish' belongs in the Enclavefile network section, not a standalone policy file"
            ),
        }
    }
}

impl std::error::Error for PolicyFileError {}

impl RawPolicyFile {
    /// Take the Enclavefile-only `publish` entries from the ingress
    /// section, leaving the file convertible. Standalone files must not
    /// carry them.
    pub fn take_publish(&mut self) -> Vec<String> {
        std::mem::take(&mut self.ingress.publish)
    }

    /// Convert to a workspace-layer bundle plus preset provenance. Files
    /// that still carry `publish` reject: only the Enclavefile path takes
    /// it first.
    pub fn into_bundle(
        self,
    ) -> Result<(RawPolicyBundle, Option<PresetProvenance>), PolicyFileError> {
        if !self.ingress.publish.is_empty() {
            return Err(PolicyFileError::PublishInStandaloneFile);
        }
        if let Some(name) = self.preset.as_deref() {
            if !self.is_content_empty() {
                return Err(PolicyFileError::PresetWithContent(name.to_string()));
            }
            let Some(found) = super::preset::preset(name) else {
                let known: Vec<String> = super::preset::PRESETS
                    .iter()
                    .map(|preset| preset.name.to_string())
                    .collect();
                return Err(PolicyFileError::UnknownPreset(name.to_string(), known));
            };
            return Ok((
                (found.bundle)(),
                Some(PresetProvenance {
                    name: found.name.to_string(),
                    version: found.version,
                }),
            ));
        }
        let Some(mode) = self.mode else {
            return Err(PolicyFileError::MissingMode);
        };
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: self.default,
                rules: self.rule,
                lists: self.list,
                profiles: self.profile,
                ceiling: None,
                ingress: self.ingress,
            },
        );
        Ok((
            RawPolicyBundle {
                layers,
                mode,
                enforcement: self.enforcement.unwrap_or(EnforcementLevel::Sni),
                dns: self.dns,
                response: self.response,
                quic: self.quic,
                tls: self.tls,
            },
            None,
        ))
    }

    /// Whether the file carries anything a preset would conflict with.
    /// `mode` counts as content: a preset file names only the preset.
    fn is_content_empty(&self) -> bool {
        self.mode.is_none()
            && self.default.is_none()
            && self.enforcement.is_none()
            && self.rule.is_empty()
            && self.list.is_empty()
            && self.profile.is_empty()
            && self.dns == DnsPolicy::default()
            && self.response == ResponsePolicy::default()
            && self.quic == QuicPolicy::default()
            && self.tls == TlsPolicy::default()
            && self.ingress.allow_from.is_empty()
            && self.ingress.deny_from.is_empty()
            && self.ingress.publish.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PRD 8.1's example, verbatim except the list (feeds are N3, but the
    /// file shape parses them today and apply-time validation refuses).
    const PRD_EXAMPLE: &str = r#"
mode = "enforce"
default = "deny"
enforcement = "sni"

[[rule]]
id = "npm"
action = "allow"
domains = ["registry.npmjs.org", "*.npmjs.org"]
ports = [443]

[[rule]]
id = "internal-db"
action = "allow"
cidrs = ["10.20.0.0/16"]
ports = [5432]
protocol = "tcp"

[dns]
upstream = ["1.1.1.1", "9.9.9.9"]
on_deny = "nxdomain"
block_private_answers = true
strip_ech = true
cname = "chain-aware"

[response]
tcp = "reset"
http = "403-page"
tls = "close"

[quic]
mode = "block"

[ingress]
allow_from = ["127.0.0.1/32"]
"#;

    #[test]
    fn prd_example_converts_to_a_workspace_bundle() {
        let file: RawPolicyFile = toml::from_str(PRD_EXAMPLE).expect("parse");
        let (bundle, provenance) = file.into_bundle().expect("convert");
        assert!(provenance.is_none());
        assert_eq!(bundle.mode, Mode::Enforce);
        assert_eq!(bundle.enforcement, EnforcementLevel::Sni);
        let workspace = &bundle.layers[&Layer::Workspace];
        assert_eq!(workspace.default, Some(DefaultAction::Deny));
        assert_eq!(workspace.rules.len(), 2);
        assert_eq!(workspace.rules[0].id.as_deref(), Some("npm"));
        assert_eq!(workspace.ingress.allow_from, vec!["127.0.0.1/32"]);
        assert_eq!(bundle.dns.upstream.len(), 2);
    }

    #[test]
    fn enforcement_defaults_to_sni_and_mode_is_required() {
        let file: RawPolicyFile = toml::from_str("mode = \"monitor\"\n").expect("parse");
        let (bundle, _) = file.into_bundle().expect("convert");
        assert_eq!(bundle.mode, Mode::Monitor);
        assert_eq!(bundle.enforcement, EnforcementLevel::Sni);

        let file: RawPolicyFile = toml::from_str("default = \"deny\"\n").expect("parse");
        assert_eq!(
            file.into_bundle().unwrap_err(),
            PolicyFileError::MissingMode
        );
    }

    #[test]
    fn preset_resolves_wholesale_and_rejects_company() {
        let file: RawPolicyFile = toml::from_str("preset = \"git-hosts\"\n").expect("parse");
        let (bundle, provenance) = file.into_bundle().expect("convert");
        assert_eq!(
            provenance,
            Some(PresetProvenance {
                name: "git-hosts".to_string(),
                version: super::super::preset::GIT_HOSTS_VERSION,
            })
        );
        assert!(!bundle.layers[&Layer::Workspace].rules.is_empty());

        let mixed: RawPolicyFile =
            toml::from_str("preset = \"git-hosts\"\nmode = \"enforce\"\n").expect("parse");
        assert!(matches!(
            mixed.into_bundle().unwrap_err(),
            PolicyFileError::PresetWithContent(_)
        ));

        let unknown: RawPolicyFile = toml::from_str("preset = \"nope\"\n").expect("parse");
        let error = unknown.into_bundle().unwrap_err();
        assert!(matches!(error, PolicyFileError::UnknownPreset(_, _)));
        assert!(error.to_string().contains("package-registries"));
    }

    #[test]
    fn publish_rejects_until_taken() {
        let toml = "mode = \"enforce\"\n[ingress]\npublish = [\"127.0.0.1:3001:3000/tcp\"]\n";
        let file: RawPolicyFile = toml::from_str(toml).expect("parse");
        assert_eq!(
            file.into_bundle().unwrap_err(),
            PolicyFileError::PublishInStandaloneFile
        );

        let mut file: RawPolicyFile = toml::from_str(toml).expect("parse");
        assert_eq!(file.take_publish(), vec!["127.0.0.1:3001:3000/tcp"]);
        assert!(file.into_bundle().is_ok());
    }

    #[test]
    fn unknown_keys_reject() {
        let file = toml::from_str::<RawPolicyFile>("mode = \"enforce\"\npublish = [\"x\"]\n");
        assert!(file.is_err(), "top-level publish moved under [ingress]");
    }

    #[test]
    fn tls_section_parses_and_converts() {
        let file: RawPolicyFile = toml::from_str(
            "mode = \"enforce\"\n[tls]\ntls_ports = [8443]\nallow_no_sni = true\n\
             verify_sni_ip = true\nmismatch_action = \"log\"\nunknown_protocol = \"allow\"\n\
             ech = \"outer-sni-only\"\nreveal_rule = false\n",
        )
        .expect("parse");
        let (bundle, _) = file.into_bundle().expect("convert");
        assert_eq!(bundle.tls.tls_ports, vec![8443]);
        assert!(bundle.tls.allow_no_sni);
        assert!(bundle.tls.verify_sni_ip);
        assert_eq!(
            bundle.tls.mismatch_action,
            Some(super::super::policy::MismatchAction::Log)
        );
        assert_eq!(
            bundle.tls.unknown_protocol,
            Some(super::super::policy::UnknownProtocol::Allow)
        );
        assert_eq!(bundle.tls.ech, super::super::policy::EchMode::OuterSniOnly);
        assert!(!bundle.tls.reveal_rule);
    }
}
