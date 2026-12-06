//! Versioned policy presets (PRD 8.7, N1.6).
//!
//! A preset is a named, versioned [`RawPolicyBundle`] fragment for the
//! workspace layer. Workspaces record the preset name and version they
//! were created from; when a preset's contents change, its `VERSION`
//! constant moves with it and existing workspaces report drift instead
//! of silently inheriting the new contents. The snapshot test below
//! pins the rendered contents, so a preset change is always an explicit
//! diff plus a version bump, never an accident.
//!
//! [`RawPolicyBundle`]: super::compiler::RawPolicyBundle

use std::collections::BTreeMap;

use super::compiler::RawPolicyBundle;
use super::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
    RawListReference, ResponsePolicy, TlsPolicy,
};
use super::rule::{Action, EnforcementLevel, PortSpecWire, Protocol, RawRule};

/// One preset: a name, a content version, and its bundle builder.
pub struct Preset {
    pub name: &'static str,
    pub version: u32,
    pub description: &'static str,
    pub bundle: fn() -> RawPolicyBundle,
}

/// Every preset this release ships, in CLI listing order.
pub const PRESETS: &[Preset] = &[
    Preset {
        name: "none",
        version: NONE_VERSION,
        description: "No network at all (loopback only)",
        bundle: none_bundle,
    },
    Preset {
        name: "loopback-only",
        version: LOOPBACK_ONLY_VERSION,
        description: "Alias of none: no network at all",
        bundle: none_bundle,
    },
    Preset {
        name: "package-registries",
        version: PACKAGE_REGISTRIES_VERSION,
        description: "Default-deny plus curated package registries on TCP 443",
        bundle: package_registries_bundle,
    },
    Preset {
        name: "git-hosts",
        version: GIT_HOSTS_VERSION,
        description: "Default-deny plus github, gitlab, and bitbucket hosts on TCP 443",
        bundle: git_hosts_bundle,
    },
    Preset {
        name: "internet",
        version: INTERNET_VERSION,
        description: "Default-allow; hardcoded protections only",
        bundle: internet_bundle,
    },
    Preset {
        name: "internet-no-lan",
        version: INTERNET_NO_LAN_VERSION,
        description:
            "Default-allow with private, loopback, link-local, and multicast ranges denied",
        bundle: internet_no_lan_bundle,
    },
    Preset {
        name: "internet-blocklists",
        version: INTERNET_BLOCKLISTS_VERSION,
        description: "internet-no-lan plus the built-in DoH resolver lists denied",
        bundle: internet_blocklists_bundle,
    },
    Preset {
        name: "host-bridge",
        version: HOST_BRIDGE_VERSION,
        description:
            "Default-deny starting point for host-local services; the admin enables host-local access and adds named allows",
        bundle: host_bridge_bundle,
    },
];

pub const NONE_VERSION: u32 = 1;
pub const LOOPBACK_ONLY_VERSION: u32 = 1;
pub const PACKAGE_REGISTRIES_VERSION: u32 = 1;
pub const GIT_HOSTS_VERSION: u32 = 1;
pub const INTERNET_VERSION: u32 = 1;
pub const INTERNET_NO_LAN_VERSION: u32 = 1;
pub const INTERNET_BLOCKLISTS_VERSION: u32 = 1;
pub const HOST_BRIDGE_VERSION: u32 = 1;

/// Look a preset up by name.
pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.name == name)
}

fn allow_domains(id: &str, comment: &str, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: Action::Allow,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: Vec::new(),
        ports: vec![PortSpecWire::Single(443)],
        protocol: Some(Protocol::Tcp),
        methods: Vec::new(),
        enforcement: None,
        comment: Some(comment.to_string()),
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

fn deny_cidrs(id: &str, comment: &str, cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: Action::Deny,
        domains: Vec::new(),
        urls: Vec::new(),
        cidrs: cidrs.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: Some(comment.to_string()),
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

fn workspace_layer(
    default: DefaultAction,
    rules: Vec<RawRule>,
) -> BTreeMap<Layer, RawLayerDocument> {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(default),
            rules,
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    layers
}

fn bundle(
    default: DefaultAction,
    rules: Vec<RawRule>,
    enforcement: EnforcementLevel,
) -> RawPolicyBundle {
    RawPolicyBundle {
        layers: workspace_layer(default, rules),
        mode: Mode::Enforce,
        enforcement,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    }
}

fn none_bundle() -> RawPolicyBundle {
    bundle(DefaultAction::Deny, Vec::new(), EnforcementLevel::Ip)
}

fn package_registries_bundle() -> RawPolicyBundle {
    let rules = vec![
        allow_domains(
            "npm",
            "npm registry",
            &["registry.npmjs.org", "registry.yarnpkg.com"],
        ),
        allow_domains(
            "pypi",
            "Python package index",
            &["pypi.org", "files.pythonhosted.org"],
        ),
        allow_domains(
            "crates",
            "Rust crates registry",
            &["crates.io", "index.crates.io", "static.crates.io"],
        ),
        allow_domains(
            "maven",
            "Maven Central",
            &["repo.maven.apache.org", "repo1.maven.org"],
        ),
        allow_domains("go-proxy", "Go module proxy", &["proxy.golang.org"]),
        allow_domains("rubygems", "Ruby gems", &["rubygems.org"]),
        allow_domains("nuget", "NuGet gallery", &["registry.nuget.org"]),
        allow_domains("packagist", "PHP packagist", &["packagist.org"]),
        allow_domains(
            "github-releases",
            "GitHub release artifacts",
            &[
                "objects.githubusercontent.com",
                "codeload.github.com",
                "raw.githubusercontent.com",
                "gist.githubusercontent.com",
                "avatars.githubusercontent.com",
            ],
        ),
        allow_domains(
            "debian",
            "Debian package mirrors",
            &["deb.debian.org", "security.debian.org"],
        ),
        allow_domains(
            "ubuntu",
            "Ubuntu package mirrors",
            &["archive.ubuntu.com", "security.ubuntu.com"],
        ),
    ];
    bundle(DefaultAction::Deny, rules, EnforcementLevel::Sni)
}

fn git_hosts_bundle() -> RawPolicyBundle {
    let rules = vec![
        allow_domains(
            "github",
            "github.com and its API, raw, and artifact hosts",
            &[
                "github.com",
                "api.github.com",
                "codeload.github.com",
                "objects.githubusercontent.com",
                "raw.githubusercontent.com",
                "gist.github.com",
            ],
        ),
        allow_domains(
            "gitlab",
            "gitlab.com and its container registry",
            &["gitlab.com", "registry.gitlab.com"],
        ),
        allow_domains(
            "bitbucket",
            "bitbucket.org and its API",
            &["bitbucket.org", "api.bitbucket.org"],
        ),
    ];
    bundle(DefaultAction::Deny, rules, EnforcementLevel::Sni)
}

fn internet_bundle() -> RawPolicyBundle {
    bundle(DefaultAction::Allow, Vec::new(), EnforcementLevel::Sni)
}

fn no_lan_rules() -> Vec<RawRule> {
    vec![
        deny_cidrs(
            "no-rfc1918",
            "private IPv4 ranges are unreachable",
            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        ),
        deny_cidrs(
            "no-special-v4",
            "loopback, link-local, CGNAT, and multicast IPv4",
            &[
                "127.0.0.0/8",
                "169.254.0.0/16",
                "100.64.0.0/10",
                "224.0.0.0/4",
            ],
        ),
        deny_cidrs(
            "no-special-v6",
            "loopback, ULA, link-local, and multicast IPv6",
            &["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"],
        ),
    ]
}

fn internet_no_lan_bundle() -> RawPolicyBundle {
    bundle(DefaultAction::Allow, no_lan_rules(), EnforcementLevel::Sni)
}

fn internet_blocklists_bundle() -> RawPolicyBundle {
    let mut out = bundle(DefaultAction::Allow, no_lan_rules(), EnforcementLevel::Sni);
    if let Some(layer) = out.layers.get_mut(&Layer::Workspace) {
        layer.lists = ["doh-endpoints@stable", "doh-networks@stable"]
            .iter()
            .map(|reference| RawListReference {
                reference: reference.to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories: Vec::new(),
            })
            .collect();
    }
    out
}

fn host_bridge_bundle() -> RawPolicyBundle {
    bundle(DefaultAction::Deny, Vec::new(), EnforcementLevel::Ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile;
    use crate::policy::AdminFlags;

    /// Every preset compiles cleanly under default admin flags.
    #[test]
    fn every_preset_compiles() {
        for preset in PRESETS {
            let compiled = compile(
                (preset.bundle)(),
                AdminFlags {
                    allow_suffix_wildcards: false,
                },
            )
            .unwrap_or_else(|error| panic!("preset '{}' does not compile: {error}", preset.name));
            assert!(
                compiled.report.diagnostics.is_empty(),
                "preset '{}' has diagnostics: {:?}",
                preset.name,
                compiled.report.diagnostics
            );
        }
    }

    /// Unknown names miss; lookup is exact and case-sensitive.
    #[test]
    fn preset_lookup_is_exact() {
        assert!(preset("package-registries").is_some());
        assert!(preset("Package-Registries").is_none());
        assert!(preset("nope").is_none());
    }

    /// The preset snapshot: rendered contents pinned so a change is an
    /// explicit diff plus a version bump, never an accident. Regenerate by
    /// running this test with `UPDATE_PRESET_SNAPSHOT=1`, reviewing the
    /// output, and replacing `testdata/preset_snapshot.txt` with it.
    #[test]
    fn preset_contents_match_snapshot() {
        let mut rendered = String::new();
        for preset in PRESETS {
            let bundle = (preset.bundle)();
            let json = serde_json::to_string_pretty(&bundle).expect("preset serializes");
            rendered.push_str(&format!(
                "=== {} v{} ===\n{json}\n",
                preset.name, preset.version
            ));
        }
        if std::env::var("UPDATE_PRESET_SNAPSHOT").is_ok() {
            eprintln!("{rendered}");
            panic!("snapshot printed for review; re-run without UPDATE_PRESET_SNAPSHOT");
        }
        assert_eq!(
            rendered, SNAPSHOT,
            "preset contents drifted; bump the preset VERSION and update the snapshot"
        );
    }

    // Generated by UPDATE_PRESET_SNAPSHOT=1; do not hand-edit.
    const SNAPSHOT: &str = include_str!("../testdata/preset_snapshot.txt");
}
