//! Policy documents and layers.
//!
//! Each layer (system, project, template, workspace) carries an optional
//! default, rules, list references, and — for system and project only — an
//! allow ceiling. [`Policy`] assembles the layers present for one
//! workspace; [`crate::decide`] evaluates requests against it.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::cidr::CidrRule;
use super::pattern::DomainPattern;
use super::psl::wildcard_base_permitted;
use super::rule::{Action, EnforcementLevel, RawRule, Rule};

mod ceiling;
mod dns;
mod document;
mod ingress;
mod layers;
mod quic;
mod refs;
mod response;
mod tls;

pub use ceiling::{Ceiling, RawCeiling};
pub(super) use dns::default_true;
pub use dns::{
    CnameMode, DnsPolicy, OnDeny, DEFAULT_MAX_TTL_SECS, DEFAULT_MIN_TTL_SECS, DEFAULT_SINKHOLE_V4,
};
pub use document::{DefaultAction, Layer, Mode, Policy, PolicyError};
pub use ingress::{IngressPolicy, RawIngressPolicy};
pub(super) use layers::check_wildcard_safety;
pub use layers::{AdminFlags, LayerPolicy, RawLayerDocument};
pub use quic::{QuicMode, QuicPolicy};
pub use refs::{ListReference, RawListReference};
pub use response::{HttpResponse, ResponsePolicy, TcpResponse, TlsResponse};
pub use tls::{EchMode, MismatchAction, TlsPolicy, UnknownProtocol};

pub const MAX_INLINE_PATTERNS: usize = 10_000;

#[cfg(test)]
mod tests;
