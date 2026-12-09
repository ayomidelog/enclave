use super::*;

impl WorkspaceNetworkPolicy {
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
}

fn validate_destination(value: &str) -> Result<()> {
    if value.contains('/') || IpAddr::from_str(value).is_ok() {
        return validate_target(value);
    }
    validate_domain(value)
}

pub(crate) fn policy_error(
    message: impl Into<String>,
    details: serde_json::Value,
) -> anyhow::Error {
    crate::error::coded_detailed(
        crate::error::ErrorCode::NetworkPolicyInvalid,
        message,
        details,
    )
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
