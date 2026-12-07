use std::net::IpAddr;

use super::ctx::{
    Decision, ListMatcher, Match3, NormalizedView, PathStep, Reason, RequestCtx, Terminal, Tier,
    Verdict,
};
use crate::cidr::{is_loopback, normalize_ip};
use crate::name::NormalizedName;
use crate::policy::{DefaultAction, Layer, Policy};
use crate::rule::{Action, Protocol, Rule};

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

/// Answer-time collapse (T2): a provisional grant — one made through
/// `Unknown` matchers — is re-run with each answer address known. The
/// first address whose full decision denies collapses the relay; `None`
/// means every address still grants. Decided legs never flip, so
/// collapse only ever narrows.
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
        let mut best_list: Option<(&crate::policy::ListReference, bool)> = None;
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
    list: &crate::policy::ListReference,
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
fn ceiling_exceeded(ceiling: &crate::policy::Ceiling, ctx: &RequestCtx) -> bool {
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
