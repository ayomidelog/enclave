use super::*;

impl WorkspaceNetworkPolicy {
    pub fn from_preset(preset: &str) -> Result<Self> {
        let policy = match preset {
            "internet" => Self::default(),
            "host-bridge" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Allow,
                egress: Vec::new(),
                ingress: lan_ingress_rules(),
                ..Self::default()
            },
            "none" | "loopback-only" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Deny,
                dns: NetworkDnsPolicy {
                    mode: DnsMode::Disabled,
                    servers: Vec::new(),
                    log_queries: false,
                },
                ..Self::default()
            },
            "internet-no-lan" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Allow,
                egress: private_deny_rules(),
                ..Self::default()
            },
            "package-registries" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Deny,
                egress: registry_allow_rules(),
                ..Self::default()
            },
            other => {
                return Err(policy_error(
                    format!("unknown network preset '{other}'"),
                    serde_json::json!({ "preset": other }),
                ));
            }
        };
        Ok(policy)
    }
}

fn lan_ingress_rules() -> Vec<IngressRule> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        .into_iter()
        .map(|source| IngressRule {
            from: vec![source.to_string()],
            ports: Vec::new(),
            protocol: None,
        })
        .collect()
}

fn registry_allow_rules() -> Vec<EgressRule> {
    [
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "files.pythonhosted.org",
        "proxy.golang.org",
        "index.crates.io",
        "static.crates.io",
        "crates.io",
        "rubygems.org",
        "repo.maven.apache.org",
        "repo1.maven.org",
        "registry.nuget.org",
        "packagist.org",
        "objects.githubusercontent.com",
        "codeload.github.com",
        "*.githubusercontent.com",
        "deb.debian.org",
        "security.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
    ]
    .into_iter()
    .map(|target| EgressRule {
        action: EgressAction::Allow,
        to: vec![target.to_string()],
        ports: vec![443],
        protocol: Some("tcp".to_string()),
    })
    .collect()
}

fn private_deny_rules() -> Vec<EgressRule> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "100.64.0.0/10",
    ]
    .into_iter()
    .map(|target| EgressRule {
        action: EgressAction::Deny,
        to: vec![target.to_string()],
        ports: Vec::new(),
        protocol: None,
    })
    .collect()
}
