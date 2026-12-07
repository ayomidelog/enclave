use super::*;

/// Transparent-proxy (T3) behavior: which ports peek TLS, and how the
/// edge cases decide. `None` actions fall back to the policy default:
/// allowlist mode denies, blocklist mode logs (mismatch) or allows
/// (unknown protocol).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsPolicy {
    /// Extra ports (beyond 443) whose connections peek TLS. Port 80 is
    /// always HTTP-handled; detection is by first bytes regardless.
    #[serde(default)]
    pub tls_ports: Vec<u16>,
    /// Allow TLS without SNI even when the destination IP is not
    /// CIDR-authorized. Default false (`reason = "no_sni"`).
    #[serde(default)]
    pub allow_no_sni: bool,
    /// Check SNI against resolver-observed addresses for the workspace.
    /// Default false (opt-in); allowlist mode already drops spoofed
    /// destinations at T1 via the proxied upstream leg.
    #[serde(default)]
    pub verify_sni_ip: bool,
    #[serde(default)]
    pub mismatch_action: Option<MismatchAction>,
    #[serde(default)]
    pub unknown_protocol: Option<UnknownProtocol>,
    #[serde(default = "default_ech_mode")]
    pub ech: EchMode,
    /// Name the rule in HTTP 403 bodies. Default true; false hides it.
    #[serde(default = "default_true")]
    pub reveal_rule: bool,
    /// Serve direct dials to the proxy listener as an explicit proxy
    /// (CONNECT + absolute/origin-form GET, resolved through policy DNS
    /// so grants apply). Default false: direct dials refuse, and the
    /// transparent path rejects CONNECT. Explicit is always in addition
    /// to transparent interception, never instead of it.
    #[serde(default)]
    pub explicit_proxy: bool,
    /// Idle seconds before a spliced connection closes, 1..=86400.
    /// Default 900 (15 min, matching NAT/conntrack expectations).
    /// Clamped, never disabled: an unclosable splice is a per-workspace
    /// resource-exhaustion vector.
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Hosts never TLS-intercepted (exact or `*.suffix` patterns):
    /// pinned or fragile endpoints that must splice opaque even when
    /// https URL rules would otherwise intercept them. SNI-only
    /// enforcement still applies; URL rules never match their traffic.
    #[serde(default)]
    pub no_intercept: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MismatchAction {
    Deny,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UnknownProtocol {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EchMode {
    Block,
    OuterSniOnly,
}

fn default_ech_mode() -> EchMode {
    EchMode::Block
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            tls_ports: Vec::new(),
            allow_no_sni: false,
            verify_sni_ip: false,
            mismatch_action: None,
            unknown_protocol: None,
            ech: EchMode::Block,
            reveal_rule: true,
            explicit_proxy: false,
            idle_timeout_secs: None,
            no_intercept: Vec::new(),
        }
    }
}

impl TlsPolicy {
    /// Whether the policy carries no TLS overrides (skipped in renders).
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Effective SNI-mismatch action: explicit wins, otherwise deny in
    /// allowlist mode and log in blocklist mode.
    pub fn resolve_mismatch(&self, default: DefaultAction) -> MismatchAction {
        self.mismatch_action.unwrap_or(match default {
            DefaultAction::Deny => MismatchAction::Deny,
            DefaultAction::Allow => MismatchAction::Log,
        })
    }

    /// Effective unknown-protocol action: explicit wins, otherwise deny
    /// in allowlist mode and allow in blocklist mode.
    pub fn resolve_unknown(&self, default: DefaultAction) -> UnknownProtocol {
        self.unknown_protocol.unwrap_or(match default {
            DefaultAction::Deny => UnknownProtocol::Deny,
            DefaultAction::Allow => UnknownProtocol::Allow,
        })
    }

    /// Effective splice idle timeout: explicit wins clamped to
    /// 1s..=24h, otherwise the 15-minute default.
    pub fn resolve_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle_timeout_secs.unwrap_or(900).clamp(1, 86_400))
    }
}
