use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::hostcmd::HostCommand;

use super::ipam;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceNetworkPolicy {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub default: PolicyDefault,
    #[serde(default)]
    pub egress: Vec<EgressRule>,
}

impl Default for WorkspaceNetworkPolicy {
    fn default() -> Self {
        Self {
            preset: None,
            default: PolicyDefault::Allow,
            egress: Vec::new(),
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
            },
            "internet-no-lan" => Self {
                preset: Some(preset.to_string()),
                default: PolicyDefault::Allow,
                egress: private_deny_rules(),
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
                validate_target(target)
                    .with_context(|| format!("network egress rule {index} target"))?;
            }
            if let Some(protocol) = rule.protocol.as_deref() {
                if !matches!(protocol, "tcp" | "udp") {
                    bail!("network egress rule {index}: protocol must be tcp or udp");
                }
                if rule.ports.is_empty() {
                    bail!("network egress rule {index}: ports are required with a protocol");
                }
            }
            if !rule.ports.is_empty() && rule.protocol.is_none() {
                bail!("network egress rule {index}: ports require a protocol");
            }
            if rule.ports.iter().any(|port| *port == 0) {
                bail!("network egress rule {index}: port 0 is not valid");
            }
        }
        Ok(())
    }

    pub fn requires_rules(&self) -> bool {
        self.default == PolicyDefault::Deny || !self.egress.is_empty()
    }

    pub fn apply(&self, pid: u32) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        let script = self.restore_script();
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
        let iptables = super::nat::detect_iptables()?;
        for args in [
            vec!["-t", "filter", "-F", "ENCLAVE_EGRESS"],
            vec!["-t", "filter", "-D", "OUTPUT", "-j", "ENCLAVE_EGRESS"],
        ] {
            let _ = HostCommand::new(&iptables)
                .args(args)
                .netns(pid)
                .discard_output()
                .run();
        }
        self.apply(pid)
    }

    pub fn restore_script(&self) -> String {
        let chain = "ENCLAVE_EGRESS";
        let mut script = format!(
            "*filter\n:{chain} - [0:0]\n-A {chain} -o lo -j ACCEPT\n\
             -A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        );
        if self.default == PolicyDefault::Deny {
            script.push_str(&format!(
                "-A {chain} -d {}/32 -p udp --dport 53 -j ACCEPT\n\
                 -A {chain} -d {}/32 -p tcp --dport 53 -j ACCEPT\n",
                ipam::GATEWAY_IP,
                ipam::GATEWAY_IP
            ));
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
        script.push_str(&format!("-A OUTPUT -j {chain}\nCOMMIT\n"));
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
