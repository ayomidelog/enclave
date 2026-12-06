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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    Proxy,
    Host,
    #[serde(rename = "none")]
    Disabled,
}

impl Default for DnsMode {
    fn default() -> Self {
        Self::Proxy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct NetworkDnsPolicy {
    #[serde(default)]
    pub mode: DnsMode,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub log_queries: bool,
}

impl Default for NetworkDnsPolicy {
    fn default() -> Self {
        Self {
            mode: DnsMode::Proxy,
            servers: Vec::new(),
            log_queries: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct NetworkLimits {
    #[serde(default)]
    pub egress_bps: Option<u64>,
    #[serde(default)]
    pub max_connections: Option<u32>,
}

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
    #[serde(default)]
    pub dns: NetworkDnsPolicy,
    #[serde(default)]
    pub limits: NetworkLimits,
}

impl Default for WorkspaceNetworkPolicy {
    fn default() -> Self {
        Self {
            preset: None,
            default: PolicyDefault::Allow,
            egress: Vec::new(),
            ingress: Vec::new(),
            dns: NetworkDnsPolicy::default(),
            limits: NetworkLimits::default(),
        }
    }
}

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

    pub fn validate(&self) -> Result<()> {
        if let Some(preset) = self.preset.as_deref() {
            if !matches!(
                preset,
                "internet"
                    | "host-bridge"
                    | "none"
                    | "loopback-only"
                    | "internet-no-lan"
                    | "package-registries"
            ) {
                return Err(policy_error(
                    format!("unknown network preset '{preset}'"),
                    serde_json::json!({ "preset": preset }),
                ));
            }
        }
        for (index, rule) in self.egress.iter().enumerate() {
            for target in &rule.to {
                validate_destination(target).map_err(|error| {
                    rule_error(
                        "egress",
                        index,
                        format!("invalid target '{target}': {error:#}"),
                    )
                })?;
            }
            validate_transport(index, &rule.ports, rule.protocol.as_deref(), "egress")?;
        }
        for (index, rule) in self.ingress.iter().enumerate() {
            for source in &rule.from {
                validate_target(source).map_err(|error| {
                    rule_error(
                        "ingress",
                        index,
                        format!("invalid source '{source}': {error:#}"),
                    )
                })?;
            }
            validate_transport(index, &rule.ports, rule.protocol.as_deref(), "ingress")?;
        }
        for server in &self.dns.servers {
            if server.parse::<IpAddr>().is_err() {
                return Err(policy_error(
                    format!("invalid dns server '{server}': must be an IP address"),
                    serde_json::json!({ "section": "dns", "server": server }),
                ));
            }
        }
        if self.dns.mode == DnsMode::Disabled && self.has_fqdn() {
            return Err(policy_error(
                "dns mode 'none' cannot enforce FQDN rules without resolution",
                serde_json::json!({ "section": "dns" }),
            ));
        }
        if self.limits.egress_bps == Some(0) {
            return Err(policy_error(
                "limits.egress_bps must be greater than zero",
                serde_json::json!({ "section": "limits", "field": "egress_bps" }),
            ));
        }
        if self.limits.max_connections == Some(0) {
            return Err(policy_error(
                "limits.max_connections must be greater than zero",
                serde_json::json!({ "section": "limits", "field": "max_connections" }),
            ));
        }
        Ok(())
    }

    pub fn requires_rules(&self) -> bool {
        self.default == PolicyDefault::Deny
            || !self.egress.is_empty()
            || !self.ingress.is_empty()
            || self.limits.egress_bps.is_some()
            || self.limits.max_connections.is_some()
            || self.dns.mode == DnsMode::Disabled
    }

    pub fn has_fqdn(&self) -> bool {
        self.egress
            .iter()
            .flat_map(|rule| rule.to.iter())
            .any(|target| IpAddr::from_str(target).is_err() && !target.contains('/'))
    }

    /// Resolve FQDN destinations into IPv4 rules.
    ///
    /// The iptables backend has no DNS proxy, so the daemon's host resolver is
    /// used when the policy is applied and on each refresh. Only IPv4
    /// addresses are installed because the enforcement path is the IPv4
    /// iptables tables. Wildcards need the proxy, so they need the nft backend.
    pub fn resolved(&self) -> Result<Self> {
        let mut resolved = self.clone();
        for rule in &mut resolved.egress {
            let mut destinations = Vec::new();
            for target in &rule.to {
                destinations.extend(resolve_target(target)?);
            }
            destinations.sort();
            destinations.dedup();
            rule.to = destinations;
        }
        Ok(resolved)
    }

    /// Resolve only the deny rules' FQDNs, leaving allow rules for the proxy.
    ///
    /// The nft proxy path matches allowed names against timeout sets the DNS
    /// proxy fills, so resolving them here would only add failure modes (and
    /// wildcards cannot resolve at all). Denials stay static.
    pub fn resolved_deny_only(&self) -> Result<Self> {
        let mut resolved = self.clone();
        for rule in &mut resolved.egress {
            if rule.action == EgressAction::Deny {
                let mut destinations = Vec::new();
                for target in &rule.to {
                    destinations.extend(resolve_target(target)?);
                }
                destinations.sort();
                destinations.dedup();
                rule.to = destinations;
            }
        }
        Ok(resolved)
    }

    pub fn apply(&self, pid: u32) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        if super::nft::available() {
            let resolved = self.resolved_for_nft()?;
            return super::nft::apply(self, &resolved, pid);
        }
        let resolved = self.resolved()?;
        self.apply_resolved(pid, &resolved)
    }

    /// Resolve what the nft ruleset needs: everything outside proxy mode, or
    /// only the deny rules when the proxy owns the allows.
    fn resolved_for_nft(&self) -> Result<Self> {
        if super::nft::requires_proxy(self) {
            self.resolved_deny_only()
        } else {
            self.resolved()
        }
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
        if super::nft::available() {
            if !self.requires_rules() {
                super::nft::remove(pid)?;
                return self.clear_iptables_chains(pid);
            }
            let resolved = self.resolved_for_nft()?;
            super::nft::apply(self, &resolved, pid)?;
            return self.clear_iptables_chains(pid);
        }
        let resolved = self.resolved()?;
        self.apply_resolved_replacing(pid, &resolved)
    }

    pub fn apply_resolved_replacing(&self, pid: u32, resolved: &Self) -> Result<()> {
        if super::nft::available() {
            return super::nft::apply(self, resolved, pid);
        }
        apply_iptables_splice(resolved, pid)
    }

    /// Remove stale iptables chains after the nft backend takes over.
    ///
    /// A policy change must not leave two generations of enforcement behind,
    /// whatever installed the old one. This calls the iptables splice
    /// directly: routing through the backend dispatch would apply the empty
    /// cleanup policy over nft and wipe the ruleset it just installed.
    fn clear_iptables_chains(&self, pid: u32) -> Result<()> {
        if super::nat::detect_iptables().is_err() {
            return Ok(());
        }
        let empty = Self {
            default: PolicyDefault::Allow,
            ..Self::default()
        };
        apply_iptables_splice(&empty, pid)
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

    /// Read the allowed/denied packet and byte counters for a running workspace.
    ///
    /// The nft backend sums its tagged verdict rules; the iptables backend
    /// parses the chain counters. A workspace without enforcement reads zeros.
    pub fn read_counters(pid: u32) -> Result<super::nft::Counters> {
        if super::nft::available() {
            return super::nft::read_counters(pid);
        }
        let mut counters = super::nft::Counters::default();
        for chain in ["ENCLAVE_EGRESS", "ENCLAVE_INGRESS"] {
            let output = HostCommand::new("iptables")
                .args(["-t", "filter", "-L", chain, "-v", "-x", "-n"])
                .netns(pid)
                .output_cap(super::nat::RULE_DUMP_CAP)
                .run()
                .with_context(|| format!("failed to read iptables chain {chain}"))?;
            if !output.success() {
                if output
                    .stderr_text()
                    .contains("No chain/target/match by that name")
                {
                    continue;
                }
                bail!(
                    "iptables -L {chain} failed ({}): {}",
                    output.status,
                    output.stderr_text().trim()
                );
            }
            add_iptables_counters(&mut counters, &output.stdout_text());
        }
        Ok(counters)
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

    /// The content digest recorded in audit entries for before/after proof.
    pub fn digest(&self) -> String {
        let rendered =
            serde_json::to_string(self).unwrap_or_else(|_| "\"unserializable\"".to_string());
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest;
        hasher.update(rendered.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

pub fn policy_path(workspace_path: &Path) -> std::path::PathBuf {
    workspace_path.join("network-policy.json")
}

fn apply_iptables_splice(resolved: &WorkspaceNetworkPolicy, pid: u32) -> Result<()> {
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

fn policy_error(message: impl Into<String>, details: serde_json::Value) -> anyhow::Error {
    crate::error::coded_detailed(
        crate::error::ErrorCode::NetworkPolicyInvalid,
        message,
        details,
    )
}

fn add_iptables_counters(counters: &mut super::nft::Counters, listing: &str) {
    for line in listing.lines().skip(2) {
        let mut fields = line.split_whitespace();
        let (Some(packets), Some(bytes), Some(target)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let packets: u64 = packets.parse().unwrap_or(0);
        let bytes: u64 = bytes.parse().unwrap_or(0);
        match target {
            "ACCEPT" => {
                counters.allowed_packets += packets;
                counters.allowed_bytes += bytes;
            }
            "DROP" => {
                counters.denied_packets += packets;
                counters.denied_bytes += bytes;
            }
            _ => {}
        }
    }
}

fn resolve_target(target: &str) -> Result<Vec<String>> {
    if target.contains('/') || IpAddr::from_str(target).is_ok() {
        return Ok(vec![target.to_string()]);
    }
    if target.starts_with("*.") {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            format!("wildcard FQDN {target} requires the nft backend with DNS proxy"),
        ));
    }
    let addresses = (target, 0)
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
    Ok(found.into_iter().collect())
}

fn rule_error(direction: &str, index: usize, message: String) -> anyhow::Error {
    policy_error(
        format!("network {direction} rule {index}: {message}"),
        serde_json::json!({ "direction": direction, "rule": index }),
    )
}

fn validate_domain(value: &str) -> Result<()> {
    let bare = value.strip_prefix("*.").unwrap_or(value);
    if bare.is_empty() || bare.len() > 253 {
        bail!("invalid FQDN {value}");
    }
    for label in bare.split('.') {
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
            return Err(rule_error(
                direction,
                index,
                "protocol must be tcp or udp".to_string(),
            ));
        }
        if ports.is_empty() {
            return Err(rule_error(
                direction,
                index,
                "ports are required with a protocol".to_string(),
            ));
        }
    }
    if !ports.is_empty() && protocol.is_none() {
        return Err(rule_error(
            direction,
            index,
            "ports require a protocol".to_string(),
        ));
    }
    if ports.iter().any(|port| *port == 0) {
        return Err(rule_error(
            direction,
            index,
            "port 0 is not valid".to_string(),
        ));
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

#[cfg(test)]
#[path = "../../tests/src/network/policy.rs"]
mod tests;
