use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::hostcmd::HostCommand;

use super::ipam;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PolicyDefault {
    Allow,
    Deny,
}

impl Default for PolicyDefault {
    fn default() -> Self {
        Self::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EgressAction {
    Allow,
    Deny,
}

impl Default for EgressAction {
    fn default() -> Self {
        Self::Allow
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct EgressRule {
    #[serde(default)]
    pub action: EgressAction,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct IngressRule {
    #[serde(default)]
    pub from: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct WorkspaceNetworkPolicy {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub default: PolicyDefault,
    #[serde(default)]
    pub egress: Vec<EgressRule>,
    #[serde(default)]
    pub ingress: Vec<IngressRule>,
}

impl Default for WorkspaceNetworkPolicy {
    fn default() -> Self {
        Self {
            preset: None,
            default: PolicyDefault::Allow,
            egress: Vec::new(),
            ingress: Vec::new(),
        }
    }
}

impl WorkspaceNetworkPolicy {
    pub fn from_preset(preset: &str) -> Result<Self> {
        let policy = match preset {
            "internet" | "bridge" => Self::default(),
            "none" | "loopback-only" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Deny,
                egress: Vec::new(),
                ingress: Vec::new(),
            },
            "internet-no-lan" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Allow,
                egress: private_deny_rules(),
                ingress: Vec::new(),
            },
            other => bail!("unknown network preset '{other}'"),
        };
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(preset) = self.preset.as_deref() {
            if !matches!(
                preset,
                "internet" | "bridge" | "none" | "loopback-only" | "internet-no-lan"
            ) {
                bail!("unknown network preset '{preset}'");
            }
        }
        for (index, rule) in self.egress.iter().enumerate() {
            for target in &rule.to {
                validate_destination(target)
                    .with_context(|| format!("network egress rule {index} target"))?;
            }
            validate_transport(index, &rule.ports, rule.protocol.as_deref(), "egress")?;
        }
        for (index, rule) in self.ingress.iter().enumerate() {
            for source in &rule.from {
                validate_target(source)
                    .with_context(|| format!("network ingress rule {index} source"))?;
            }
            validate_transport(index, &rule.ports, rule.protocol.as_deref(), "ingress")?;
        }
        Ok(())
    }

    pub fn requires_rules(&self) -> bool {
        self.default == PolicyDefault::Deny || !self.egress.is_empty() || !self.ingress.is_empty()
    }

    pub fn has_fqdn(&self) -> bool {
        self.egress
            .iter()
            .flat_map(|rule| rule.to.iter())
            .any(|target| IpAddr::from_str(target).is_err() && !target.contains('/'))
    }

    /// Resolve FQDN destinations into IPv4 rules.
    ///
    /// The workspace path does not get a DNS proxy in this build, so the
    /// daemon's host resolver is used when the policy is applied and on each
    /// refresh. Only IPv4 addresses are installed because the enforcement path
    /// is the IPv4 iptables tables.
    pub fn resolved(&self) -> Result<Self> {
        let mut resolved = self.clone();
        for rule in &mut resolved.egress {
            let mut destinations = Vec::new();
            for target in &rule.to {
                if target.contains('/') || IpAddr::from_str(target).is_ok() {
                    destinations.push(target.clone());
                    continue;
                }
                let addresses = (target.as_str(), 0)
                    .to_socket_addrs()
                    .with_context(|| format!("failed to resolve FQDN {target}"))?;
                let mut found = BTreeSet::new();
                for address in addresses {
                    if let IpAddr::V4(address) = address.ip() {
                        found.insert(address.to_string());
                    }
                }
                if found.is_empty() {
                    bail!("FQDN {target} has no IPv4 address");
                }
                destinations.extend(found);
            }
            destinations.sort();
            destinations.dedup();
            rule.to = destinations;
        }
        Ok(resolved)
    }

    pub fn apply(&self, pid: u32) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        let resolved = self.resolved()?;
        self.apply_resolved(pid, &resolved)
    }

    pub fn apply_resolved(&self, pid: u32, resolved: &Self) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        let script = resolved.restore_script();
        let output = HostCommand::new("iptables-restore")
            .arg("--noflush")
            .netns(pid)
            .stdin(script.into_bytes())
            .run()
            .context("failed to apply workspace network policy")?;
        if !output.success() {
            bail!(
                "iptables-restore failed for workspace network policy ({}): {}",
                output.status,
                output.stderr_text().trim()
            );
        }
        Ok(())
    }

    pub fn apply_replacing(&self, pid: u32) -> Result<()> {
        let resolved = self.resolved()?;
        self.apply_resolved_replacing(pid, &resolved)
    }

    pub fn apply_resolved_replacing(&self, pid: u32, resolved: &Self) -> Result<()> {
        let saved = HostCommand::new("iptables-save")
            .args(["-t", "filter"])
            .netns(pid)
            .output_cap(super::nat::RULE_DUMP_CAP)
            .run_checked()
            .context("failed to read the workspace filter table")?;
        let script = splice_ruleset(&saved.stdout_text(), &resolved.chain_section());
        let output = HostCommand::new("iptables-restore")
            .netns(pid)
            .stdin(script.into_bytes())
            .run()
            .context("failed to replace the workspace network policy")?;
        if !output.success() {
            bail!(
                "iptables-restore failed for workspace network policy ({}): {}",
                output.status,
                output.stderr_text().trim()
            );
        }
        Ok(())
    }

    pub fn restore_script(&self) -> String {
        format!("*filter\n{}COMMIT\n", self.chain_section())
    }

    pub fn chain_section(&self) -> String {
        if !self.requires_rules() {
            return String::new();
        }
        let chain = "ENCLAVE_EGRESS";
        let ingress = "ENCLAVE_INGRESS";
        let mut script = format!(
            ":{chain} - [0:0]\n:{ingress} - [0:0]\n\
             -A {chain} -o lo -j ACCEPT\n\
             -A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        );
        if !self.egress.is_empty() {
            let mut resolvers = vec![ipam::GATEWAY_IP.to_string()];
            resolvers.extend(
                super::dns::resolver_ips()
                    .into_iter()
                    .filter_map(|address| match address {
                        IpAddr::V4(address) => Some(address.to_string()),
                        IpAddr::V6(_) => None,
                    }),
            );
            resolvers.sort();
            resolvers.dedup();
            for resolver in resolvers {
                script.push_str(&format!(
                    "-A {chain} -d {resolver} -p udp --dport 53 -j ACCEPT\n\
                     -A {chain} -d {resolver} -p tcp --dport 53 -j ACCEPT\n"
                ));
            }
        }
        for rule in &self.egress {
            let target = match rule.action {
                EgressAction::Allow => "ACCEPT",
                EgressAction::Deny => "DROP",
            };
            let destinations = if rule.to.is_empty() {
                vec![None]
            } else {
                rule.to.iter().map(|target| Some(target.as_str())).collect()
            };
            for destination in destinations {
                if rule.protocol.is_none() || rule.ports.is_empty() {
                    script.push_str(&format!(
                        "-A {chain}{} -j {target}\n",
                        destination
                            .map(|destination| format!(" -d {destination}"))
                            .unwrap_or_default()
                    ));
                    continue;
                }
                let protocol = rule.protocol.as_deref().unwrap_or("tcp");
                for port in &rule.ports {
                    script.push_str(&format!(
                        "-A {chain}{} -p {protocol} --dport {port} -j {target}\n",
                        destination
                            .map(|destination| format!(" -d {destination}"))
                            .unwrap_or_default()
                    ));
                }
            }
        }
        if self.default == PolicyDefault::Deny {
            script.push_str(&format!("-A {chain} -j DROP\n"));
        }
        if !self.ingress.is_empty() {
            script.push_str(&format!(
                "-A {ingress} -i lo -j ACCEPT\n\
                 -A {ingress} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
            ));
            for rule in &self.ingress {
                let sources = if rule.from.is_empty() {
                    vec![None]
                } else {
                    rule.from
                        .iter()
                        .map(|source| Some(source.as_str()))
                        .collect()
                };
                let protocol = rule.protocol.as_deref();
                for source in sources {
                    if protocol.is_none() || rule.ports.is_empty() {
                        script.push_str(&format!(
                            "-A {ingress}{} -j ACCEPT\n",
                            source
                                .map(|source| format!(" -s {source}"))
                                .unwrap_or_default()
                        ));
                        continue;
                    }
                    for port in &rule.ports {
                        script.push_str(&format!(
                            "-A {ingress}{} -p {} --dport {port} -j ACCEPT\n",
                            source
                                .map(|source| format!(" -s {source}"))
                                .unwrap_or_default(),
                            protocol.unwrap_or("tcp")
                        ));
                    }
                }
            }
            script.push_str(&format!("-A {ingress} -j DROP\n-A INPUT -j {ingress}\n"));
        }
        script.push_str(&format!("-A OUTPUT -j {chain}\n"));
        script
    }

    pub fn write(&self, workspace_path: &Path) -> Result<()> {
        let path = policy_path(workspace_path);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(self)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))
    }

    pub fn read(workspace_path: &Path) -> Result<Self> {
        let path = policy_path(workspace_path);
        match std::fs::read(&path) {
            Ok(raw) => {
                let policy: Self = serde_json::from_slice(&raw)
                    .with_context(|| format!("failed to parse {}", path.display()))?;
                policy.validate()?;
                Ok(policy)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
        }
    }
}

pub fn policy_path(workspace_path: &Path) -> std::path::PathBuf {
    workspace_path.join("network-policy.json")
}

fn splice_ruleset(saved: &str, section: &str) -> String {
    let mut script = String::from("*filter\n");
    for line in saved.lines() {
        let line = line.trim();
        if line == "COMMIT"
            || line == "*filter"
            || line.starts_with(":ENCLAVE_")
            || line.starts_with("-A ENCLAVE_")
            || line.contains("-j ENCLAVE_")
        {
            continue;
        }
        script.push_str(line);
        script.push('\n');
    }
    script.push_str(section);
    if !section.is_empty() && !section.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("COMMIT\n");
    script
}

fn validate_destination(value: &str) -> Result<()> {
    if value.contains('/') || IpAddr::from_str(value).is_ok() {
        return validate_target(value);
    }
    validate_domain(value)
}

fn validate_domain(value: &str) -> Result<()> {
    if value.starts_with("*.") {
        bail!("wildcard FQDN {value} requires a DNS proxy, which is not available");
    }
    if value.is_empty() || value.len() > 253 {
        bail!("invalid FQDN {value}");
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid FQDN label in {value}");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            bail!("invalid FQDN label in {value}");
        }
    }
    Ok(())
}

fn validate_transport(
    index: usize,
    ports: &[u16],
    protocol: Option<&str>,
    direction: &str,
) -> Result<()> {
    if let Some(protocol) = protocol {
        if !matches!(protocol, "tcp" | "udp") {
            bail!("network {direction} rule {index}: protocol must be tcp or udp");
        }
        if ports.is_empty() {
            bail!("network {direction} rule {index}: ports are required with a protocol");
        }
    }
    if !ports.is_empty() && protocol.is_none() {
        bail!("network {direction} rule {index}: ports require a protocol");
    }
    if ports.iter().any(|port| *port == 0) {
        bail!("network {direction} rule {index}: port 0 is not valid");
    }
    Ok(())
}

fn validate_target(value: &str) -> Result<()> {
    if let Some((address, prefix)) = value.split_once('/') {
        IpAddr::from_str(address).with_context(|| format!("invalid address in {value}"))?;
        let prefix: u8 = prefix
            .parse()
            .with_context(|| format!("invalid prefix in {value}"))?;
        let max = if address.contains(':') { 128 } else { 32 };
        if prefix > max {
            bail!("prefix /{prefix} is too large for {address}");
        }
        return Ok(());
    }
    IpAddr::from_str(value).with_context(|| format!("invalid address {value}"))?;
    Ok(())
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

#[cfg(test)]
#[path = "../../tests/src/network/policy.rs"]
mod tests;
