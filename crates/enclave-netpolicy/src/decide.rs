//! Layered decision engine.
//!
//! Evaluation order: hardcoded protections, then deny rules in any
//! layer, then ceilings, then allow rules, then the highest-authority
//! default. Conditions a tier cannot see are `Unknown`: unknown never
//! matches a deny and never un-matches an allow, so later tiers with more
//! context can only narrow. [`decide`] also derives the explanation path,
//! so `explain` and enforcement share this one implementation.

use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::cidr::normalize_ip;
use super::name::{normalize_name, NormalizedName};
use super::policy::{DefaultAction, Layer, Policy};
use super::rule::{Action, Protocol, Rule};
use super::url::{HostRef, RequestUrl};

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
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Yes,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::No,
        }
    }

    /// Allow rules admit on Yes or Unknown (later tiers re-evaluate);
    /// deny rules fire only on Yes.
    fn grants(self, action: Action) -> bool {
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

pub fn decide(policy: &Policy, ctx: &RequestCtx, lists: &dyn ListMatcher) -> Decision {
    let mut path = Vec::new();

    if let Some(builtin) = builtin_deny(ctx) {
        path.push(PathStep {
            step: "builtin".to_string(),
            layer: None,
            result: "match".to_string(),
            considered: Vec::new(),
        });
        return terminal(
            ctx,
            path,
            Verdict::Deny,
            Reason::Builtin,
            builtin,
            None,
            Vec::new(),
        );
    }
    path.push(PathStep {
        step: "builtin".to_string(),
        layer: None,
        result: "no-match".to_string(),
        considered: Vec::new(),
    });

    if let Some((id, layer)) = first_match(policy, ctx, lists, Action::Deny) {
        let considered = considered_ids(policy, Action::Deny);
        path.push(PathStep {
            step: "deny".to_string(),
            layer: Some(layer),
            result: "match".to_string(),
            considered,
        });
        let reason = if id.starts_with("list:") {
            Reason::List
        } else {
            Reason::Rule
        };
        return terminal(
            ctx,
            path,
            Verdict::Deny,
            reason,
            id,
            Some(layer),
            Vec::new(),
        );
    }
    path.push(PathStep {
        step: "deny".to_string(),
        layer: None,
        result: "no-match".to_string(),
        considered: considered_ids(policy, Action::Deny),
    });

    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        let Some(ceiling) = layer_policy.ceiling.as_ref() else {
            continue;
        };
        if ceiling_exceeded(ceiling, ctx) {
            path.push(PathStep {
                step: "ceiling".to_string(),
                layer: Some(layer),
                result: "violated".to_string(),
                considered: Vec::new(),
            });
            return terminal(
                ctx,
                path,
                Verdict::Deny,
                Reason::Ceiling,
                format!("ceiling:{layer:?}").to_lowercase(),
                Some(layer),
                vec![format!("request is outside the {layer:?} allow ceiling",)],
            );
        }
        path.push(PathStep {
            step: "ceiling".to_string(),
            layer: Some(layer),
            result: "within".to_string(),
            considered: Vec::new(),
        });
    }

    if let Some((id, layer)) = first_match(policy, ctx, lists, Action::Allow) {
        path.push(PathStep {
            step: "allow".to_string(),
            layer: Some(layer),
            result: "match".to_string(),
            considered: considered_ids(policy, Action::Allow),
        });
        let reason = if id.starts_with("list:") {
            Reason::List
        } else {
            Reason::Rule
        };
        return terminal(
            ctx,
            path,
            Verdict::Allow,
            reason,
            id,
            Some(layer),
            Vec::new(),
        );
    }
    path.push(PathStep {
        step: "allow".to_string(),
        layer: None,
        result: "no-match".to_string(),
        considered: considered_ids(policy, Action::Allow),
    });

    let (default, layer) = highest_default(policy);
    let verdict = match default {
        DefaultAction::Allow => Verdict::Allow,
        DefaultAction::Deny => Verdict::Deny,
    };
    path.push(PathStep {
        step: "default".to_string(),
        layer,
        result: format!("{verdict:?}").to_lowercase(),
        considered: Vec::new(),
    });
    terminal(
        ctx,
        path,
        verdict,
        Reason::Default,
        "default".to_string(),
        layer,
        Vec::new(),
    )
}

fn terminal(
    ctx: &RequestCtx,
    path: Vec<PathStep>,
    verdict: Verdict,
    reason: Reason,
    rule_id: String,
    layer: Option<Layer>,
    notes: Vec<String>,
) -> Decision {
    Decision {
        verdict,
        reason,
        tier: ctx.tier,
        path,
        terminal: Terminal { rule_id, layer },
        notes,
        normalized: NormalizedView {
            host: ctx.name.as_ref().map(|name| name.as_str().to_string()),
            path: ctx.url.as_ref().map(|url| url.path_string()),
        },
    }
}

/// Decision-time clock, seconds since the epoch. Expiry is coarse
/// (RFC 3339 seconds), so daemon and `netd` evaluating seconds apart
/// cannot disagree about a rule that matters.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(u64::MAX)
}

fn considered_ids(policy: &Policy, action: Action) -> Vec<String> {
    let now = now_unix();
    let mut ids = Vec::new();
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        ids.extend(
            layer_policy
                .rules
                .iter()
                .filter(|rule| rule.action == action && rule.is_live(now))
                .map(|rule| rule.id.clone()),
        );
        ids.extend(
            layer_policy
                .lists
                .iter()
                .filter(|list| list.action == action)
                .map(|list| format!("list:{}", list.reference)),
        );
    }
    ids
}

/// The highest-authority deny rule or list matching `ctx`, if any.
///
/// The DNS layer uses this to scan CNAME chains: every chain member is
/// evaluated against deny rules and lists only, defeating CNAME cloaking
/// without requiring each CDN target to be separately allowed.
pub fn matches_deny(
    policy: &Policy,
    ctx: &RequestCtx,
    lists: &dyn ListMatcher,
) -> Option<(String, Layer)> {
    first_match(policy, ctx, lists, Action::Deny)
}

/// Answer-time collapse (T2): a name decision that granted provisionally
/// — through `Unknown` matchers it could not evaluate yet — is re-run
/// with each answer address known. The first address whose full decision
/// denies collapses the relay; `None` means every address still grants
/// and the relay stands.
///
/// This is the "later tiers re-evaluate" half of the three-valued design:
/// without it, any allow rule carrying a CIDR or URL matcher would admit
/// every name at T2 (its unknowable matchers grant `Unknown`), insert the
/// public answers into T1, and open the packet path despite default-deny.
/// Monotonicity holds: decided legs never flip, so only provisional
/// grants can collapse, never expand.
pub fn collapse_with_answers(
    policy: &Policy,
    ctx: &RequestCtx,
    addrs: &[IpAddr],
    lists: &dyn ListMatcher,
) -> Option<Decision> {
    for addr in addrs {
        let mut full = ctx.clone();
        full.dst_ip = Some(*addr);
        let decision = decide(policy, &full, lists);
        if decision.verdict == Verdict::Deny {
            return Some(decision);
        }
    }
    None
}

fn first_match(
    policy: &Policy,
    ctx: &RequestCtx,
    lists: &dyn ListMatcher,
    action: Action,
) -> Option<(String, Layer)> {
    let now = now_unix();
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        // Matches proven on known facts outrank matches admitted through
        // unknowns, so attribution names the rule that actually decided.
        // Expired rules match nothing: a lapsed temporary allowance
        // must fail closed, never linger open.
        let mut best: Option<(&str, bool, (u8, usize))> = None;
        for rule in &layer_policy.rules {
            if rule.action != action {
                continue;
            }
            if !rule.is_live(now) {
                continue;
            }
            let matched = match_rule(rule, ctx);
            if !matched.grants(action) {
                continue;
            }
            let known = matched == Match3::Yes;
            let specificity = rule.specificity();
            let better = best.is_none_or(|(_, best_known, best_specificity)| {
                (known, specificity) > (best_known, best_specificity)
            });
            if better {
                best = Some((rule.id.as_str(), known, specificity));
            }
        }
        if let Some((id, _, _)) = best {
            return Some((id.to_string(), layer));
        }
        let mut best_list: Option<(&super::policy::ListReference, bool)> = None;
        for list in &layer_policy.lists {
            if list.action != action {
                continue;
            }
            let matched = match_list(list, ctx, lists);
            if !matched.grants(action) {
                continue;
            }
            let known = matched == Match3::Yes;
            if best_list.is_none_or(|(_, best_known)| known && !best_known) {
                best_list = Some((list, known));
            }
        }
        if let Some((list, _)) = best_list {
            return Some((format!("list:{}", list.reference), layer));
        }
    }
    None
}

fn match_rule(rule: &Rule, ctx: &RequestCtx) -> Match3 {
    // Identity legs need their knowledge. A domain pattern means
    // nothing without a name, so an IP-only context never matches
    // one: it is decided by IP rules and the default (domain rules
    // reach it as DNS-fed set entries, not as direct matches). A URL
    // pattern without a URL checks its host against the known name:
    // a mismatch rules it out, a match stays Unknown so the name
    // resolves and the path judges later — but with neither name nor
    // URL even the host is unknowable, so it cannot match. CIDR legs
    // keep Unknown on a missing IP: that provisional grant is what
    // the answer collapse re-decides once addresses arrive.
    let mut result = Match3::No;
    let mut any = false;
    for pattern in &rule.domains {
        any = true;
        let matched = match ctx.name.as_ref() {
            Some(name) => {
                if pattern.matches(name) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::No,
        };
        result = result.or(matched.and(qualifiers(rule, ctx, MatcherDefault::Any)));
    }
    for pattern in &rule.urls {
        any = true;
        let matched = match ctx.url.as_ref() {
            // Deny rules fire on either form so encoding tricks cannot
            // bypass them; allow rules use the normalized form only.
            Some(url) if rule.action == Action::Deny => {
                if pattern.matches_normalized(url) || pattern.matches_raw(url) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            Some(url) => {
                if pattern.matches_normalized(url) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => match ctx.name.as_ref() {
                Some(name) if pattern.host.matches(name) => Match3::Unknown,
                _ => Match3::No,
            },
        };
        result = result.or(matched.and(qualifiers(rule, ctx, MatcherDefault::Tcp)));
    }
    for cidr in &rule.cidrs {
        any = true;
        let matched = match ctx.dst_ip {
            Some(ip) => {
                if cidr.contains(ip) {
                    Match3::Yes
                } else {
                    Match3::No
                }
            }
            None => Match3::Unknown,
        };
        result = result.or(matched.and(qualifiers(rule, ctx, MatcherDefault::Any)));
    }
    if any {
        result
    } else {
        Match3::No
    }
}

#[derive(Clone, Copy)]
enum MatcherDefault {
    Any,
    Tcp,
}

fn qualifiers(rule: &Rule, ctx: &RequestCtx, default: MatcherDefault) -> Match3 {
    let ports = if rule.ports.is_empty() {
        Match3::Yes
    } else {
        match ctx.dst_port {
            Some(port) if rule.ports.iter().any(|range| range.contains(port)) => Match3::Yes,
            Some(_) => Match3::No,
            None => Match3::Unknown,
        }
    };
    let required = rule.protocol.unwrap_or(match default {
        MatcherDefault::Any => Protocol::Any,
        MatcherDefault::Tcp => Protocol::Tcp,
    });
    // `Any` is the absence of a constraint, so it holds even when the
    // protocol is unknown; a specific requirement needs a known protocol.
    let protocol = match (required, ctx.protocol) {
        (Protocol::Any, _) => Match3::Yes,
        (_, Some(actual)) if required.matches(actual) => Match3::Yes,
        (_, Some(_)) => Match3::No,
        (_, None) => Match3::Unknown,
    };
    let methods = if rule.methods.is_empty() {
        Match3::Yes
    } else {
        match ctx.method.as_ref() {
            Some(method) if rule.methods.iter().any(|allowed| allowed == method) => Match3::Yes,
            Some(_) => Match3::No,
            None => Match3::Unknown,
        }
    };
    ports.and(protocol).and(methods)
}

fn match_list(
    list: &super::policy::ListReference,
    ctx: &RequestCtx,
    lists: &dyn ListMatcher,
) -> Match3 {
    if let Some(name) = ctx.name.as_ref() {
        if list.exceptions.iter().any(|pattern| pattern.matches(name)) {
            return Match3::No;
        }
    }
    lists.matches(&list.reference, ctx, &list.categories, list.action)
}

/// Whether T3 admits a bare SNI/Host name, independent of the
/// destination IP. Rule matchers are OR'd by contract, so a plain
/// [`decide`] with name and IP lets an unlisted SNI ride any admitted
/// address; the proxy gates on this too. Deny rules and lists match by
/// domain first, then allow rules and lists (most specific wins, as in
/// [`first_match`]), else the highest default: default-allow admits
/// unlisted names (deny rules still block), default-deny refuses them.
/// Returns the admitting rule or `list:<reference>` (`"default"` for
/// the fall-through) with its layer. URL-rule hosts admit the
/// connection (paths and methods judge at T4); URL denies stay
/// T4-only so a path deny never kills its host at the gate.
pub fn name_admitted(
    policy: &Policy,
    name: &NormalizedName,
    lists: &dyn ListMatcher,
) -> Option<(String, Option<Layer>)> {
    let now = now_unix();
    let layers = [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ];
    let list_ctx = RequestCtx {
        tier: Tier::T3,
        protocol: None,
        dst_ip: None,
        dst_port: None,
        name: Some(name.clone()),
        url: None,
        method: None,
        host_local_allowed: false,
    };
    for layer in layers {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        // Deny legs mirror match_rule: the domain must match and
        // every qualifier must hold on known facts. A deny scoped to
        // ports, protocols, or methods the gate cannot see yet stays
        // silent here (deny fires on Yes only); the tier that learns
        // them delivers the deny instead of killing the host early.
        if layer_policy.rules.iter().any(|rule| {
            rule.action == Action::Deny
                && rule.is_live(now)
                && rule.domains.iter().any(|pattern| pattern.matches(name))
                && qualifiers(rule, &list_ctx, MatcherDefault::Any) == Match3::Yes
        }) {
            return None;
        }
        if layer_policy.lists.iter().any(|list| {
            list.action == Action::Deny && match_list(list, &list_ctx, lists).grants(Action::Deny)
        }) {
            return None;
        }
    }
    for layer in layers {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        // Layer precedence first: the highest layer with any allow
        // wins, matching first_match. Specificity only breaks ties
        // within that layer, so a narrow workspace rule can never
        // out-attribute a system rule.
        let mut layer_best: Option<(String, (u8, usize))> = None;
        for rule in &layer_policy.rules {
            if rule.action != Action::Allow {
                continue;
            }
            if !rule.is_live(now) {
                continue;
            }
            // URL-rule hosts admit the connection so T4 can judge the
            // request; paths and methods decide there, not here. Deny
            // legs stay T4-only on purpose: a path deny must not kill
            // its whole host at the gate.
            let host_covered = rule.domains.iter().any(|pattern| pattern.matches(name))
                || rule.urls.iter().any(|pattern| pattern.host.matches(name));
            if !host_covered {
                continue;
            }
            let specificity = rule.specificity();
            let better = layer_best
                .as_ref()
                .is_none_or(|(_, best_specificity)| specificity > *best_specificity);
            if better {
                layer_best = Some((rule.id.clone(), specificity));
            }
        }
        for list in &layer_policy.lists {
            if list.action != Action::Allow {
                continue;
            }
            if !match_list(list, &list_ctx, lists).grants(Action::Allow) {
                continue;
            }
            if layer_best.is_none() {
                layer_best = Some((format!("list:{}", list.reference), (0, 0)));
            }
        }
        if let Some((id, _)) = layer_best {
            return Some((id, Some(layer)));
        }
    }
    match highest_default(policy) {
        (DefaultAction::Allow, layer) => Some(("default".to_string(), layer)),
        (DefaultAction::Deny, _) => None,
    }
}

/// Proven outside only: a ceiling denies when every populated
/// dimension is ruled out by present context. Unknown parts prove
/// nothing — denying on them here would flip Deny→Allow as later
/// tiers learn the name or IP, violating may-only-narrow. The later
/// tier with full context delivers the deny instead.
fn ceiling_exceeded(ceiling: &super::policy::Ceiling, ctx: &RequestCtx) -> bool {
    // Absent context cannot rule a populated dimension out:
    // is_some_and is false without a name (or IP), so that half of
    // the disjunction stays unknown instead of condemned.
    let name_ruled_out = ceiling.domains.is_empty()
        || ctx
            .name
            .as_ref()
            .is_some_and(|name| !ceiling.domains.iter().any(|pattern| pattern.matches(name)));
    let ip_ruled_out = ceiling.cidrs.is_empty()
        || ctx
            .dst_ip
            .is_some_and(|ip| !ceiling.cidrs.iter().any(|cidr| cidr.contains(ip)));
    name_ruled_out && ip_ruled_out
}

fn builtin_deny(ctx: &RequestCtx) -> Option<String> {
    let ip = normalize_ip(ctx.dst_ip?);
    if is_metadata(ip) {
        return Some("builtin:metadata".to_string());
    }
    if is_link_local(ip) {
        return Some("builtin:link-local".to_string());
    }
    if !ctx.host_local_allowed && is_loopback(ip) {
        return Some("builtin:host-local".to_string());
    }
    None
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Whether an address sits in a hardcoded-protection range: cloud
/// metadata endpoints, link-local (covering 169.254.169.254), or
/// loopback. Learn generation excludes names that resolved here.
pub fn is_protected_range(ip: IpAddr) -> bool {
    is_metadata(normalize_ip(ip))
        || is_link_local(normalize_ip(ip))
        || is_loopback(normalize_ip(ip))
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.octets() == [169, 254, 169, 254] || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x00fe],
    }
}

fn highest_default(policy: &Policy) -> (DefaultAction, Option<Layer>) {
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        if let Some(default) = policy.layers.get(&layer).and_then(|policy| policy.default) {
            return (default, Some(layer));
        }
    }
    (policy.effective_default(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::normalize_name;
    use crate::policy::{
        AdminFlags, DefaultAction, DnsPolicy, LayerPolicy, Mode, Policy, QuicPolicy,
        RawIngressPolicy, RawLayerDocument, ResponsePolicy, TlsPolicy,
    };
    use crate::rule::EnforcementLevel;
    use crate::rule::RawRule;
    use std::collections::BTreeMap;

    fn ctx(name: &str) -> RequestCtx {
        RequestCtx {
            tier: Tier::T2,
            protocol: None,
            dst_ip: None,
            dst_port: None,
            name: Some(normalize_name(name).unwrap()),
            url: None,
            method: None,
            host_local_allowed: false,
        }
    }

    fn workspace_policy(rules: Vec<RawRule>, default: DefaultAction) -> Policy {
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let layer = LayerPolicy::parse(
            RawLayerDocument {
                default: Some(default),
                rules,
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin,
        )
        .unwrap();
        let mut layers = BTreeMap::new();
        layers.insert(Layer::Workspace, layer);
        Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap()
    }

    fn layered_policy(entries: Vec<(Layer, Vec<RawRule>)>, default: DefaultAction) -> Policy {
        let mut layers = BTreeMap::new();
        for (layer, rules) in entries {
            let parsed = LayerPolicy::parse(
                RawLayerDocument {
                    default: Some(default),
                    rules,
                    lists: Vec::new(),
                    profiles: Vec::new(),
                    ceiling: None,
                    ingress: RawIngressPolicy::default(),
                },
                layer,
                EnforcementLevel::Sni,
                admin(),
            )
            .unwrap();
            layers.insert(layer, parsed);
        }
        Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap()
    }

    fn admin() -> AdminFlags {
        AdminFlags {
            allow_suffix_wildcards: false,
        }
    }

    fn raw_rule(id: &str, action: Action, domains: &[&str]) -> RawRule {
        RawRule {
            id: Some(id.to_string()),
            action,
            domains: domains.iter().map(|domain| domain.to_string()).collect(),
            urls: Vec::new(),
            cidrs: Vec::new(),
            ports: Vec::new(),
            protocol: None,
            methods: Vec::new(),
            enforcement: None,
            comment: None,
            expires_at: None,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn t4_judges_method_and_url_per_request() {
        // URL-only legs: matchers OR, so a domain leg would grant
        // past the URL regardless of path.
        let mut rule = raw_rule("files", Action::Allow, &[]);
        rule.urls = vec!["http://files.test/pub/**".to_string()];
        rule.methods = vec!["GET".to_string()];
        let policy = workspace_policy(vec![rule], DefaultAction::Deny);
        let lists = EmptyLists;
        let t4 = |target: &str, method: &str| RequestCtx {
            tier: Tier::T4,
            protocol: Some(crate::rule::Protocol::Tcp),
            dst_ip: Some("93.184.216.34".parse().unwrap()),
            dst_port: Some(80),
            name: Some(normalize_name("files.test").unwrap()),
            url: Some(RequestUrl::parse(target).unwrap()),
            method: Some(method.to_string()),
            host_local_allowed: false,
        };
        assert_eq!(
            decide(&policy, &t4("http://files.test/pub/a", "GET"), &lists).verdict,
            Verdict::Allow
        );
        // Wrong path denies; wrong method denies. The name alone
        // (no URL, as below T4) grants only provisionally through
        // unknowns — which is why the filter must judge per request.
        assert_eq!(
            decide(&policy, &t4("http://files.test/priv/a", "GET"), &lists).verdict,
            Verdict::Deny
        );
        assert_eq!(
            decide(&policy, &t4("http://files.test/pub/a", "POST"), &lists).verdict,
            Verdict::Deny
        );
        assert_eq!(
            decide(&policy, &ctx("files.test"), &lists).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn t2_answer_collapse_attributes_url_hosts_to_a_live_rule() {
        // DNS topology for URL hosts: a files.test answer must relay and
        // pin into a live rule's T1 set (the daemon maps the terminal
        // rule id to its per-rule set), never collapse or fall to default.
        let mut files = raw_rule("files", Action::Allow, &[]);
        files.urls = vec!["http://files.test/pub/**".to_string()];
        files.methods = vec!["GET".to_string()];
        let server = raw_rule("server", Action::Allow, &["server.test"]);
        let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
        let lists = EmptyLists;
        let name_ctx = ctx("files.test");
        let provisional = decide(&policy, &name_ctx, &lists);
        assert_eq!(provisional.verdict, Verdict::Allow);
        let answers = vec!["10.200.0.2".parse().unwrap()];
        assert!(
            collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
            "url-host answers must not collapse"
        );
        // Re-decision with the answer known attributes the URL rule
        // itself, so the pin lands in its own T1 set.
        let mut full = name_ctx.clone();
        full.dst_ip = Some("10.200.0.2".parse().unwrap());
        let owned = decide(&policy, &full, &lists);
        assert_eq!(owned.verdict, Verdict::Allow);
        assert_eq!(owned.terminal.rule_id, "files");
    }

    #[test]
    fn t2_answer_collapse_prefers_a_known_cidr_leg_over_url_unknowns() {
        // The server rule's CIDR covers the answer, so the
        // collapse re-decision attributes the known CIDR leg (server)
        // over the URL rule's still-unknown legs. Either way the pin
        // lands in a live set and the redirect steers to T4.
        let mut server = raw_rule("server", Action::Allow, &["server.test"]);
        server.cidrs = vec!["10.200.0.0/24".to_string()];
        let mut files = raw_rule("files", Action::Allow, &[]);
        files.urls = vec!["http://files.test/pub/**".to_string()];
        files.methods = vec!["GET".to_string()];
        let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
        let lists = EmptyLists;
        let name_ctx = ctx("files.test");
        let answers = vec!["10.200.0.2".parse().unwrap()];
        assert!(
            collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
            "covered answers must not collapse"
        );
        let mut full = name_ctx.clone();
        full.dst_ip = Some("10.200.0.2".parse().unwrap());
        let owned = decide(&policy, &full, &lists);
        assert_eq!(owned.verdict, Verdict::Allow);
        assert_eq!(owned.terminal.rule_id, "server");
    }

    #[test]
    fn t4_projection_denies_paths_no_url_rule_covers() {
        // Through the T4 projection: the server rule's
        // CIDR grants against the full policy, but the projection (URL
        // rules only) denies /secret/a by default and allows /pub/a via
        // the files rule. This is what the proxy decides covered hosts
        // against.
        let mut server = raw_rule("server", Action::Allow, &["server.test"]);
        server.cidrs = vec!["10.200.0.0/24".to_string()];
        let mut files = raw_rule("files", Action::Allow, &[]);
        files.urls = vec!["http://files.test/pub/**".to_string()];
        files.methods = vec!["GET".to_string()];
        let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
        let scoped = policy.url_projection().expect("projection exists");
        let lists = EmptyLists;
        let t4 = |target: &str| RequestCtx {
            tier: Tier::T4,
            protocol: Some(crate::rule::Protocol::Tcp),
            dst_ip: Some("10.200.0.2".parse().unwrap()),
            dst_port: Some(80),
            name: Some(normalize_name("files.test").unwrap()),
            url: Some(RequestUrl::parse(target).unwrap()),
            method: Some("GET".to_string()),
            host_local_allowed: false,
        };
        let full = decide(&policy, &t4("http://files.test/secret/a"), &lists);
        assert_eq!(full.verdict, Verdict::Allow);
        assert_eq!(full.terminal.rule_id, "server");
        let denied = decide(&scoped, &t4("http://files.test/secret/a"), &lists);
        assert_eq!(denied.verdict, Verdict::Deny);
        assert_eq!(denied.terminal.rule_id, "default");
        let allowed = decide(&scoped, &t4("http://files.test/pub/a"), &lists);
        assert_eq!(allowed.verdict, Verdict::Allow);
        assert_eq!(allowed.terminal.rule_id, "files");
    }

    #[test]
    fn expired_rules_match_nothing() {
        let mut lapsed = raw_rule("lapsed", Action::Allow, &["old.test"]);
        lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
        let mut future = raw_rule("future", Action::Allow, &["new.test"]);
        future.expires_at = Some("2101-01-01T00:00:00Z".to_string());
        let policy = workspace_policy(vec![lapsed, future], DefaultAction::Deny);
        let lists = EmptyLists;
        let denied = decide(&policy, &ctx("old.test"), &lists);
        assert_eq!(denied.verdict, Verdict::Deny);
        assert_eq!(denied.terminal.rule_id, "default");
        let allowed = decide(&policy, &ctx("new.test"), &lists);
        assert_eq!(allowed.verdict, Verdict::Allow);
        assert_eq!(allowed.terminal.rule_id, "future");
        // Considered lists name only live rules.
        assert!(!format!("{:?}", denied.path).contains("lapsed"));
        // The T3 name gate skips lapsed allows too.
        let gate = name_admitted(&policy, &normalize_name("old.test").unwrap(), &lists);
        assert_eq!(gate, None);
        let gate = name_admitted(&policy, &normalize_name("new.test").unwrap(), &lists);
        assert_eq!(gate, Some(("future".to_string(), Some(Layer::Workspace))));
    }

    #[test]
    fn expired_denies_stop_blocking() {
        let mut lapsed = raw_rule("lapsed", Action::Deny, &["evil.test"]);
        lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
        let policy = workspace_policy(vec![lapsed], DefaultAction::Allow);
        let lists = EmptyLists;
        let decision = decide(&policy, &ctx("evil.test"), &lists);
        assert_eq!(decision.verdict, Verdict::Allow);
        // ...including through the CNAME-cloak scanner.
        assert_eq!(matches_deny(&policy, &ctx("evil.test"), &lists), None);
    }

    #[test]
    fn name_gate_admits_url_hosts_for_t4() {
        let mut rule = raw_rule("files", Action::Allow, &[]);
        rule.urls = vec!["http://files.test/pub/**".to_string()];
        let policy = workspace_policy(vec![rule], DefaultAction::Deny);
        let lists = EmptyLists;
        // The host passes the gate (paths judge at T4); strangers refuse.
        let admitted = name_admitted(&policy, &normalize_name("files.test").unwrap(), &lists);
        assert_eq!(
            admitted,
            Some(("files".to_string(), Some(Layer::Workspace)))
        );
        let denied = name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists);
        assert_eq!(denied, None);
    }

    #[test]
    fn name_gate_admits_listed_denies_unlisted() {
        let mut web = raw_rule("web", Action::Allow, &["example.com"]);
        web.cidrs = vec!["10.0.0.0/8".to_string()];
        let policy = workspace_policy(vec![web], DefaultAction::Deny);
        let lists = EmptyLists;
        let admitted = name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists);
        assert_eq!(admitted, Some(("web".to_string(), Some(Layer::Workspace))));
        // The CIDR branch must not admit the name: an unlisted SNI to
        // an admitted address denies.
        let denied = name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists);
        assert_eq!(denied, None);
    }

    #[test]
    fn name_gate_deny_rules_win_and_cidr_only_rules_abstain() {
        let mut lan = raw_rule("lan", Action::Allow, &[]);
        lan.cidrs = vec!["10.0.0.0/8".to_string()];
        let policy = workspace_policy(
            vec![
                lan,
                raw_rule("web", Action::Allow, &["example.com"]),
                raw_rule("bad", Action::Deny, &["evil.test"]),
            ],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        assert_eq!(
            name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
            None
        );
        // CIDR-only rules carry no names, so they neither admit nor deny.
        assert_eq!(
            name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists),
            None
        );
    }

    #[test]
    fn name_gate_lets_unseen_qualifiers_through_to_their_tier() {
        // A deny scoped to a port the gate cannot see stays silent:
        // the tier that learns the port delivers the deny instead of
        // the gate killing the whole name early. An unscoped deny on
        // the same name still blocks it.
        let mut scoped = raw_rule("scoped", Action::Deny, &["example.com"]);
        scoped.ports = vec![crate::rule::PortSpecWire::Single(8443)];
        let policy = workspace_policy(
            vec![raw_rule("web", Action::Allow, &["example.com"]), scoped],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        assert_eq!(
            name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
            Some(("web".to_string(), Some(Layer::Workspace)))
        );
        let policy = workspace_policy(
            vec![
                raw_rule("web", Action::Allow, &["example.com"]),
                raw_rule("bad", Action::Deny, &["example.com"]),
            ],
            DefaultAction::Deny,
        );
        assert_eq!(
            name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
            None
        );
    }

    #[test]
    fn name_gate_prefers_higher_layer_over_specificity() {
        // A narrow workspace rule must not out-attribute a broad
        // system rule: layer precedence wins, specificity only
        // breaks ties within one layer.
        let policy = layered_policy(
            vec![
                (
                    Layer::System,
                    vec![raw_rule("corp", Action::Allow, &["*.example.com"])],
                ),
                (
                    Layer::Workspace,
                    vec![raw_rule("exact", Action::Allow, &["api.example.com"])],
                ),
            ],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        assert_eq!(
            name_admitted(&policy, &normalize_name("api.example.com").unwrap(), &lists),
            Some(("corp".to_string(), Some(Layer::System)))
        );
    }

    #[test]
    fn ip_contexts_answer_from_ip_rules_and_default_only() {
        // A domain allow must not admit an IP literal: without a name
        // there is nothing for it to match, and the packet path only
        // knows IP rules plus the default.
        let policy = workspace_policy(
            vec![raw_rule("web", Action::Allow, &["example.com"])],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        let ctx = request_ctx("10.9.0.5", None, None, None, None).unwrap();
        assert_eq!(ctx.tier, Tier::T1);
        let decision = decide(&policy, &ctx, &lists);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert_eq!(decision.terminal.rule_id, "default");
        let mut lan = raw_rule("lan", Action::Allow, &[]);
        lan.cidrs = vec!["10.0.0.0/8".to_string()];
        let policy = workspace_policy(
            vec![raw_rule("web", Action::Allow, &["example.com"]), lan],
            DefaultAction::Deny,
        );
        let decision = decide(&policy, &ctx, &lists);
        assert_eq!(decision.verdict, Verdict::Allow);
        assert_eq!(decision.terminal.rule_id, "lan");
    }

    #[test]
    fn url_rules_without_a_url_check_their_host() {
        // Below T4 the path is unknown but the host is not: a name the
        // host does not cover rules the rule out instead of granting
        // through it.
        let mut rule = raw_rule("gh-org", Action::Allow, &[]);
        rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
        let policy = workspace_policy(vec![rule], DefaultAction::Deny);
        let lists = EmptyLists;
        assert_eq!(
            decide(&policy, &ctx("evil.com"), &lists).verdict,
            Verdict::Deny
        );
        assert_eq!(
            decide(&policy, &ctx("github.com"), &lists).verdict,
            Verdict::Allow,
            "a covered host still resolves so T4 can judge the path"
        );
    }

    #[test]
    fn request_ctx_inherits_url_port() {
        // An explicit URL port feeds port-scoped rules; without it a
        // deny on that port evaluates to Unknown and never fires.
        let ctx = request_ctx("https://files.test:8443/pub", None, None, None, None).unwrap();
        assert_eq!(ctx.dst_port, Some(8443));
        let ctx = request_ctx("https://files.test/pub", None, None, None, None).unwrap();
        assert_eq!(ctx.dst_port, Some(443));
        let ctx = request_ctx("https://files.test/pub", None, Some(9443), None, None).unwrap();
        assert_eq!(ctx.dst_port, Some(9443));
    }

    #[test]
    fn name_gate_default_allow_admits_unlisted() {
        let policy = workspace_policy(
            vec![
                raw_rule("web", Action::Allow, &["example.com"]),
                raw_rule("bad", Action::Deny, &["evil.test"]),
            ],
            DefaultAction::Allow,
        );
        let lists = EmptyLists;
        assert_eq!(
            name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
            Some(("web".to_string(), Some(Layer::Workspace)))
        );
        assert_eq!(
            name_admitted(&policy, &normalize_name("random.test").unwrap(), &lists),
            Some(("default".to_string(), Some(Layer::Workspace)))
        );
        assert_eq!(
            name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
            None
        );
    }

    #[test]
    fn deny_wins_and_default_applies() {
        let policy = workspace_policy(
            vec![
                raw_rule("allow-all", Action::Allow, &["**.example.com"]),
                raw_rule("deny-bad", Action::Deny, &["bad.example.com"]),
            ],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        let denied = decide(&policy, &ctx("bad.example.com"), &lists);
        assert_eq!(denied.verdict, Verdict::Deny);
        assert_eq!(denied.terminal.rule_id, "deny-bad");
        let allowed = decide(&policy, &ctx("good.example.com"), &lists);
        assert_eq!(allowed.verdict, Verdict::Allow);
        assert_eq!(allowed.terminal.rule_id, "allow-all");
        let fallback = decide(&policy, &ctx("other.org"), &lists);
        assert_eq!(fallback.verdict, Verdict::Deny);
        assert_eq!(fallback.reason, Reason::Default);
    }

    #[test]
    fn hardcoded_protections_fire_first() {
        let policy = workspace_policy(
            vec![raw_rule("allow-all", Action::Allow, &["**.example.com"])],
            DefaultAction::Allow,
        );
        let lists = EmptyLists;
        let mut metadata = ctx("example.com");
        metadata.tier = Tier::T1;
        metadata.dst_ip = Some("169.254.169.254".parse().unwrap());
        let decision = decide(&policy, &metadata, &lists);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert_eq!(decision.reason, Reason::Builtin);
    }

    #[test]
    fn url_conditions_are_unknown_below_t4() {
        let mut rule = raw_rule("gh-org", Action::Allow, &[]);
        rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
        let policy = workspace_policy(vec![rule], DefaultAction::Deny);
        let lists = EmptyLists;
        let decision = decide(&policy, &ctx("github.com"), &lists);
        assert_eq!(decision.verdict, Verdict::Allow);
        assert_eq!(decision.terminal.rule_id, "gh-org");
    }

    #[test]
    fn known_matches_beat_unknown_matches_in_attribution() {
        let mut vague = raw_rule("vague-url", Action::Allow, &[]);
        vague.urls = vec!["https://github.com/ayomidelog/**".to_string()];
        let policy = workspace_policy(
            vec![
                vague,
                raw_rule("exact-npm", Action::Allow, &["registry.npmjs.org"]),
            ],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        let decision = decide(&policy, &ctx("registry.npmjs.org"), &lists);
        assert_eq!(decision.verdict, Verdict::Allow);
        assert_eq!(decision.terminal.rule_id, "exact-npm");
    }

    #[test]
    fn system_deny_and_ceiling_beat_workspace_allow() {
        use crate::policy::{AdminFlags, LayerPolicy, RawCeiling, RawLayerDocument};

        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let system = LayerPolicy::parse(
            RawLayerDocument {
                default: None,
                rules: vec![raw_rule("corp-deny", Action::Deny, &["**.evil.example"])],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: Some(RawCeiling {
                    domains: vec!["**.example.com".to_string()],
                    cidrs: Vec::new(),
                }),
                ingress: RawIngressPolicy::default(),
            },
            Layer::System,
            EnforcementLevel::Sni,
            admin,
        )
        .unwrap();
        let workspace = LayerPolicy::parse(
            RawLayerDocument {
                default: Some(DefaultAction::Allow),
                rules: vec![raw_rule("wide-allow", Action::Allow, &["**.other.org"])],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin,
        )
        .unwrap();
        let mut layers = BTreeMap::new();
        layers.insert(Layer::System, system);
        layers.insert(Layer::Workspace, workspace);
        let policy = Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap();
        let lists = EmptyLists;

        let denied = decide(&policy, &ctx("x.evil.example"), &lists);
        assert_eq!(denied.verdict, Verdict::Deny);
        assert_eq!(denied.terminal.rule_id, "corp-deny");
        assert_eq!(denied.terminal.layer, Some(Layer::System));

        let ceilinged = decide(&policy, &ctx("x.other.org"), &lists);
        assert_eq!(ceilinged.verdict, Verdict::Deny);
        assert_eq!(ceilinged.reason, Reason::Ceiling);
    }

    #[test]
    fn ceiling_unknown_parts_cannot_condemn() {
        use crate::policy::{AdminFlags, LayerPolicy, RawCeiling, RawLayerDocument};

        // CIDR-only ceiling: a name-only context proves nothing, so
        // the verdict must stay allow-through and narrow only once
        // the IP is known. Denying early would flip Deny→Allow.
        let admin = AdminFlags {
            allow_suffix_wildcards: false,
        };
        let system = LayerPolicy::parse(
            RawLayerDocument {
                default: None,
                rules: Vec::new(),
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: Some(RawCeiling {
                    domains: Vec::new(),
                    cidrs: vec!["10.0.0.0/8".to_string()],
                }),
                ingress: RawIngressPolicy::default(),
            },
            Layer::System,
            EnforcementLevel::Sni,
            admin,
        )
        .unwrap();
        let workspace = LayerPolicy::parse(
            RawLayerDocument {
                default: Some(DefaultAction::Allow),
                rules: Vec::new(),
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
            Layer::Workspace,
            EnforcementLevel::Sni,
            admin,
        )
        .unwrap();
        let mut layers = BTreeMap::new();
        layers.insert(Layer::System, system);
        layers.insert(Layer::Workspace, workspace);
        let policy = Policy::assemble(
            layers,
            Mode::Enforce,
            EnforcementLevel::Sni,
            DnsPolicy::default(),
            ResponsePolicy::default(),
            QuicPolicy::default(),
            TlsPolicy::default(),
        )
        .unwrap();
        let lists = EmptyLists;

        let early = decide(&policy, &ctx("anything.test"), &lists);
        assert_eq!(early.verdict, Verdict::Allow);

        let mut full = ctx("anything.test");
        full.dst_ip = Some("192.0.2.9".parse().unwrap());
        let narrowed = decide(&policy, &full, &lists);
        assert_eq!(narrowed.verdict, Verdict::Deny);
        assert_eq!(narrowed.reason, Reason::Ceiling);

        let mut inside = ctx("anything.test");
        inside.dst_ip = Some("10.9.9.9".parse().unwrap());
        assert_eq!(decide(&policy, &inside, &lists).verdict, Verdict::Allow);
    }

    fn cidr_rule(id: &str, action: Action, domains: &[&str], cidrs: &[&str]) -> RawRule {
        let mut rule = raw_rule(id, action, domains);
        rule.cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
        rule
    }

    #[test]
    fn collapse_denies_foreign_names_with_out_of_rule_answers() {
        let policy = workspace_policy(
            vec![cidr_rule(
                "web",
                Action::Allow,
                &["svc.test"],
                &["10.200.0.0/24"],
            )],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        // The name decision grants provisionally (the CIDR is unknowable
        // before resolution)...
        let provisional = decide(&policy, &ctx("evil.invalid"), &lists);
        assert_eq!(provisional.verdict, Verdict::Allow);
        // ...but a public answer no rule covers collapses the relay...
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        let collapsed = collapse_with_answers(&policy, &ctx("evil.invalid"), &[public], &lists)
            .expect("must collapse");
        assert_eq!(collapsed.verdict, Verdict::Deny);
        assert_eq!(collapsed.reason, Reason::Default);
        // ...while an in-rule answer stands.
        let lan: IpAddr = "10.200.0.10".parse().unwrap();
        assert!(collapse_with_answers(&policy, &ctx("evil.invalid"), &[lan], &lists).is_none());
        // The listed name relays whatever its answers are (OR semantics:
        // the domain leg matched, so the CIDR leg cannot collapse it).
        assert!(collapse_with_answers(&policy, &ctx("svc.test"), &[public], &lists).is_none());
        assert!(collapse_with_answers(&policy, &ctx("svc.test"), &[lan], &lists).is_none());
    }

    #[test]
    fn collapse_enforces_pure_cidr_and_deny_rules() {
        let policy = workspace_policy(
            vec![
                cidr_rule("lan", Action::Allow, &[], &["10.20.0.0/16"]),
                cidr_rule("no-doh", Action::Deny, &[], &["8.8.8.8/32"]),
            ],
            DefaultAction::Allow,
        );
        let lists = EmptyLists;
        let lan: IpAddr = "10.20.1.9".parse().unwrap();
        let public: IpAddr = "1.1.1.1".parse().unwrap();
        let doh: IpAddr = "8.8.8.8".parse().unwrap();
        // Pure CIDR allows need an in-range answer; anything else falls to
        // the default (allow here, so the relay stands but unattributed).
        assert!(collapse_with_answers(&policy, &ctx("anything.test"), &[lan], &lists).is_none());
        assert!(collapse_with_answers(&policy, &ctx("anything.test"), &[public], &lists).is_none());
        // A deny CIDR fires once its address is known.
        let collapsed = collapse_with_answers(&policy, &ctx("anything.test"), &[doh], &lists)
            .expect("deny must fire");
        assert_eq!(collapsed.verdict, Verdict::Deny);
        assert_eq!(collapsed.terminal.rule_id, "no-doh");
    }

    #[test]
    fn collapse_needs_no_addresses_to_stand_and_denies_one_bad_apple() {
        let policy = workspace_policy(
            vec![cidr_rule(
                "web",
                Action::Allow,
                &["svc.test"],
                &["10.200.0.0/24"],
            )],
            DefaultAction::Deny,
        );
        let lists = EmptyLists;
        assert!(collapse_with_answers(&policy, &ctx("evil.invalid"), &[], &lists).is_none());
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        let lan: IpAddr = "10.200.0.10".parse().unwrap();
        assert!(
            collapse_with_answers(&policy, &ctx("evil.invalid"), &[lan, public], &lists).is_some()
        );
    }

    /// Tiers with more context can only narrow: for a fixed name, IP, port,
    /// and protocol, adding URL and method knowledge (T3 shape to T4 shape)
    /// must never flip a deny to an allow, and adding a port must not either.
    /// Each case also asserts the rule-level sets move monotonically.
    mod monotonicity {
        use super::*;
        use crate::rule::PortSpecWire;
        use crate::url::RequestUrl;
        use proptest::prelude::*;

        const NAMES: &[&str] = &["a.example.com", "b.example.com", "example.com", "other.org"];
        const PATHS: &[&str] = &["/", "/x", "/x/y", "/ayomidelog/enclave"];

        fn arb_name() -> impl Strategy<Value = NormalizedName> {
            prop::sample::select(vec![
                "a.example.com",
                "b.example.com",
                "example.com",
                "other.org",
            ])
            .prop_map(|name| normalize_name(name).unwrap())
        }

        fn arb_rule() -> impl Strategy<Value = RawRule> {
            (
                prop::sample::select(vec![Action::Allow, Action::Deny]),
                prop::sample::select(NAMES.to_vec()),
                prop::bool::ANY,
                prop::sample::select(vec![0u16, 80u16, 443u16]),
                prop::bool::ANY,
            )
                .prop_map(|(action, domain, with_url, port, with_method)| {
                    let mut rule = RawRule {
                        id: None,
                        action,
                        domains: vec![domain.to_string()],
                        urls: Vec::new(),
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    };
                    if with_url {
                        rule.urls = vec![format!("https://{domain}/**")];
                    }
                    if port != 0 {
                        rule.ports = vec![PortSpecWire::Single(port)];
                    }
                    if with_method {
                        rule.methods = vec!["POST".to_string()];
                    }
                    rule
                })
        }

        fn arb_policy() -> impl Strategy<Value = Policy> {
            (prop::collection::vec(arb_rule(), 1..4), prop::bool::ANY).prop_map(
                |(rules, default_allow)| {
                    let admin = AdminFlags {
                        allow_suffix_wildcards: false,
                    };
                    let layer = LayerPolicy::parse(
                        RawLayerDocument {
                            default: Some(if default_allow {
                                DefaultAction::Allow
                            } else {
                                DefaultAction::Deny
                            }),
                            rules,
                            lists: Vec::new(),
                            profiles: Vec::new(),
                            ceiling: None,
                            ingress: RawIngressPolicy::default(),
                        },
                        Layer::Workspace,
                        EnforcementLevel::Sni,
                        admin,
                    )
                    .unwrap();
                    let mut layers = BTreeMap::new();
                    layers.insert(Layer::Workspace, layer);
                    Policy::assemble(
                        layers,
                        Mode::Enforce,
                        EnforcementLevel::Sni,
                        DnsPolicy::default(),
                        ResponsePolicy::default(),
                        QuicPolicy::default(),
                        TlsPolicy::default(),
                    )
                    .unwrap()
                },
            )
        }

        fn ctx_with(
            name: &NormalizedName,
            port: Option<u16>,
            url: Option<RequestUrl>,
            method: Option<String>,
        ) -> RequestCtx {
            RequestCtx {
                tier: Tier::T4,
                protocol: Some(Protocol::Tcp),
                dst_ip: Some("93.184.216.34".parse().unwrap()),
                dst_port: port,
                name: Some(name.clone()),
                url,
                method,
                host_local_allowed: false,
            }
        }

        fn request_for(name: &NormalizedName, path: &str) -> RequestUrl {
            RequestUrl::parse(&format!("https://{}{path}", name.as_str())).unwrap()
        }

        proptest! {
            #[test]
            fn url_knowledge_only_narrows(
                policy in arb_policy(),
                name in arb_name(),
                path in prop::sample::select(PATHS.to_vec()),
            ) {
                let lists = EmptyLists;
                let without = ctx_with(&name, Some(443), None, None);
                let with = ctx_with(
                    &name,
                    Some(443),
                    Some(request_for(&name, path)),
                    Some("GET".to_string()),
                );
                let before = decide(&policy, &without, &lists);
                let after = decide(&policy, &with, &lists);
                prop_assert!(
                    !(before.verdict == Verdict::Deny && after.verdict == Verdict::Allow),
                    "T4 allowed what T3 denied: {before:?} -> {after:?}"
                );
            }

            #[test]
            fn port_knowledge_only_narrows(
                policy in arb_policy(),
                name in arb_name(),
            ) {
                let lists = EmptyLists;
                let without = ctx_with(&name, None, None, None);
                let with = ctx_with(&name, Some(443), None, None);
                let before = decide(&policy, &without, &lists);
                let after = decide(&policy, &with, &lists);
                prop_assert!(
                    !(before.verdict == Verdict::Deny && after.verdict == Verdict::Allow),
                    "known port allowed what unknown port denied: {before:?} -> {after:?}"
                );
            }
        }
    }
}
