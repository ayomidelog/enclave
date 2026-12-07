use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::name::{normalize_name, NormalizedName};
use crate::policy::Layer;
use crate::rule::{Action, Protocol};
use crate::url::{HostRef, RequestUrl};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Tier {
    T1,
    T2,
    T3,
    T4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCtx {
    pub tier: Tier,
    /// L4 protocol of the eventual connection. `None` at T2, where only the
    /// DNS transport is known and it says nothing about the connection.
    pub protocol: Option<Protocol>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub name: Option<NormalizedName>,
    pub url: Option<RequestUrl>,
    pub method: Option<String>,
    /// Daemon config: loopback reachable despite hardcoded protections.
    pub host_local_allowed: bool,
}

/// Why a hypothetical request could not be turned into a [`RequestCtx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtxError {
    BadTarget(String),
    UnknownTier(String),
}

impl std::fmt::Display for CtxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadTarget(message) => write!(f, "invalid explain target: {message}"),
            Self::UnknownTier(tier) => write!(f, "unknown tier '{tier}'"),
        }
    }
}

impl std::error::Error for CtxError {}

/// Build a [`RequestCtx`] from the parts every `explain` frontend collects:
/// a target (URL, domain, or IP literal) plus optional overrides.
///
/// Tier inference: URLs evaluate at T4, IP literals at T1, bare names at
/// T2. An explicit `tier` (`t1`..`t4`) wins. Protocol is TCP whenever a URL
/// is present or the tier implies a connection (T3/T4); at T1/T2 without a
/// URL it stays unknown. This is the one implementation shared by the
/// offline CLI and the daemon endpoints, so both explain identically.
pub fn request_ctx(
    target: &str,
    method: Option<&str>,
    port: Option<u16>,
    ip: Option<IpAddr>,
    tier: Option<&str>,
) -> Result<RequestCtx, CtxError> {
    let literal_ip = target.parse::<IpAddr>().ok();
    let url = if target.contains("://") {
        Some(RequestUrl::parse(target).map_err(|error| CtxError::BadTarget(error.to_string()))?)
    } else {
        None
    };
    let name = match &url {
        Some(url) => match &url.host {
            HostRef::Name(name) => Some(name.clone()),
            HostRef::Ip(_) => None,
        },
        None if literal_ip.is_some() => None,
        None => {
            Some(normalize_name(target).map_err(|error| CtxError::BadTarget(error.to_string()))?)
        }
    };
    let tier = match tier {
        Some("t1") => Tier::T1,
        Some("t2") => Tier::T2,
        Some("t3") => Tier::T3,
        Some("t4") => Tier::T4,
        Some(other) => return Err(CtxError::UnknownTier(other.to_string())),
        None => {
            if url.is_some() {
                Tier::T4
            } else if literal_ip.is_some() {
                Tier::T1
            } else {
                Tier::T2
            }
        }
    };
    let protocol = match (&url, tier) {
        (Some(_), _) | (None, Tier::T3) | (None, Tier::T4) => Some(Protocol::Tcp),
        _ => None,
    };
    // A URL always carries a concrete port (explicit or scheme
    // default); without it, port-scoped denies evaluate to Unknown
    // and never fire for URL contexts.
    let port = port.or_else(|| url.as_ref().map(|parsed| parsed.port));
    Ok(RequestCtx {
        tier,
        protocol,
        dst_ip: ip.or(literal_ip),
        dst_port: port,
        name,
        url,
        method: method.map(|method| method.to_ascii_uppercase()),
        host_local_allowed: false,
    })
}

/// Three-valued match for tiered evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match3 {
    Yes,
    No,
    Unknown,
}

impl Match3 {
    pub(crate) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Yes,
        }
    }

    pub(crate) fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::No,
        }
    }

    /// Allow rules admit on Yes or Unknown (later tiers re-evaluate);
    /// deny rules fire only on Yes.
    pub(crate) fn grants(self, action: Action) -> bool {
        matches!(
            (self, action),
            (Self::Yes, _) | (Self::Unknown, Action::Allow)
        )
    }
}

pub trait ListMatcher {
    fn matches(
        &self,
        reference: &str,
        ctx: &RequestCtx,
        categories: &[String],
        action: Action,
    ) -> Match3;
}

pub struct EmptyLists;

impl ListMatcher for EmptyLists {
    fn matches(
        &self,
        _reference: &str,
        _ctx: &RequestCtx,
        _categories: &[String],
        _action: Action,
    ) -> Match3 {
        Match3::No
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Rule,
    List,
    Default,
    Builtin,
    Ceiling,
    NoSni,
    EchBlocked,
    SniIpMismatch,
    FrontingDetected,
    UpstreamCertInvalid,
    RebindingBlocked,
    Capacity,
    EnforcerUnavailable,
    UnknownProtocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PathStep {
    pub step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<Layer>,
    pub result: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub considered: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Terminal {
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<Layer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NormalizedView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Decision {
    pub verdict: Verdict,
    pub reason: Reason,
    pub tier: Tier,
    pub path: Vec<PathStep>,
    pub terminal: Terminal,
    #[serde(default)]
    pub notes: Vec<String>,
    pub normalized: NormalizedView,
}
