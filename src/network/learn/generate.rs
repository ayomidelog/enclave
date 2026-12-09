use super::*;

/// Generate candidate names, plain list text, and allow rules from an
/// aggregate: names matching the verdict filter with at least
/// `min_hits`, sorted by matching hits. Rules carry observed T3
/// ports and a review comment (hits, first sighting); names without
/// T3 sightings generate portless rules.
///
/// Names that resolved to hardcoded-protection ranges and names
/// matching an exclusion list never generate: they land in
/// `excluded` with their reason instead. Output is a reviewable
/// fragment only — generation never applies anything.
pub fn generate(
    aggregate: &BTreeMap<String, ObservedName>,
    options: &GenerateOptions<'_>,
) -> serde_json::Value {
    let mut entries: Vec<(&String, &ObservedName)> = aggregate
        .iter()
        .filter(|(_, observed)| options.verdict.hits(observed) >= options.min_hits.max(1))
        .collect();
    entries.sort_by(|left, right| {
        options
            .verdict
            .hits(right.1)
            .cmp(&options.verdict.hits(left.1))
            .then_with(|| left.0.cmp(right.0))
    });
    let mut excluded = Vec::new();
    let mut kept = Vec::new();
    for (name, observed) in entries {
        if let Some(reason) = protected_reason(observed) {
            excluded.push(Excluded {
                name: (*name).clone(),
                reason,
                list: None,
            });
        } else if let Some(list) = options.exclude.iter().find(|list| list.matches(name)) {
            excluded.push(Excluded {
                name: (*name).clone(),
                reason: "matches exclusion list".to_string(),
                list: Some(list.reference.clone()),
            });
        } else {
            kept.push((name, observed));
        }
    }
    let mut groups = match options.granularity {
        Granularity::Host => merge_siblings(&kept, options.merge)
            .into_iter()
            .map(|group| {
                let rule = host_rule(&group);
                RuleGroup {
                    matchers: vec![group.matcher],
                    rule,
                }
            })
            .collect::<Vec<_>>(),
        Granularity::RegistrableDomain => registrable_rules(&kept),
        Granularity::UrlPrefix => prefix_rules(&kept, &mut excluded),
    };
    groups.truncate(options.top.max(1));
    let matchers: Vec<String> = groups
        .iter()
        .flat_map(|group| group.matchers.iter().cloned())
        .collect();
    let rules: Vec<serde_json::Value> = groups.into_iter().map(|group| group.rule).collect();
    let mut text = matchers.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    serde_json::json!({
        "granularity": options.granularity.as_str(),
        "names": matchers,
        "text": text,
        "rules": rules,
        "excluded": excluded
            .iter()
            .map(|entry| serde_json::json!({
                "name": entry.name,
                "reason": entry.reason,
                "list": entry.list,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Why a name must not generate, when its resolved addresses sit in
/// hardcoded-protection ranges.
fn protected_reason(observed: &ObservedName) -> Option<String> {
    for ip in &observed.sample_ips {
        if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
            if enclave_netpolicy::decide::is_protected_range(addr) {
                return Some(format!("resolved to hardcoded-protection range ({ip})"));
            }
        }
    }
    None
}

/// One host-granularity output group: a lone name or merged siblings.
struct HostGroup {
    matcher: String,
    names: Vec<String>,
    hits: u64,
    first_seen: String,
    ports: BTreeSet<u16>,
}

/// Group qualifying names by immediate parent, collapsing groups of
/// at least `threshold` siblings into one `*.parent` matcher.
/// Without a threshold every name stands alone.
fn merge_siblings(
    entries: &[(&String, &ObservedName)],
    threshold: Option<usize>,
) -> Vec<HostGroup> {
    let Some(threshold) = threshold.filter(|threshold| *threshold >= 2) else {
        return entries
            .iter()
            .map(|(name, observed)| HostGroup {
                matcher: (*name).clone(),
                names: vec![(*name).clone()],
                hits: observed.hits,
                first_seen: observed.first_seen.clone(),
                ports: observed.ports.clone(),
            })
            .collect();
    };
    let mut by_parent: BTreeMap<String, Vec<(&String, &ObservedName)>> = BTreeMap::new();
    for entry in entries {
        by_parent
            .entry(parent_domain(entry.0))
            .or_default()
            .push(*entry);
    }
    let mut groups = Vec::new();
    for (parent, members) in by_parent {
        if parent.is_empty() || members.len() < threshold {
            for (name, observed) in members {
                groups.push(HostGroup {
                    matcher: name.clone(),
                    names: vec![name.clone()],
                    hits: observed.hits,
                    first_seen: observed.first_seen.clone(),
                    ports: observed.ports.clone(),
                });
            }
            continue;
        }
        let mut ports = BTreeSet::new();
        let mut hits = 0;
        let mut first_seen = String::new();
        let mut names = Vec::new();
        for (name, observed) in members {
            hits += observed.hits;
            if first_seen.is_empty() || observed.first_seen < first_seen {
                first_seen = observed.first_seen.clone();
            }
            ports.extend(observed.ports.iter().copied());
            names.push(name.clone());
        }
        groups.push(HostGroup {
            matcher: format!("*.{parent}"),
            names,
            hits,
            first_seen,
            ports,
        });
    }
    groups.sort_by(|left, right| {
        right
            .hits
            .cmp(&left.hits)
            .then_with(|| left.matcher.cmp(&right.matcher))
    });
    groups
}

/// The immediate parent domain (`b.example.com` for `a.b.example.com`),
/// or empty for bare names that cannot merge.
fn parent_domain(name: &str) -> String {
    match name.split_once('.') {
        Some((_, parent)) if !parent.is_empty() => parent.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn host_rule(group: &HostGroup) -> serde_json::Value {
    let mut comment = format!(
        "learned: {} hits, first seen {}",
        group.hits, group.first_seen
    );
    if group.names.len() > 1 {
        comment.push_str(&format!(" ({} merged siblings)", group.names.len()));
    }
    serde_json::json!({
        "id": slug_id(&group.matcher),
        "action": "allow",
        "domains": [group.matcher],
        "ports": group.ports.iter().collect::<Vec<_>>(),
        "comment": comment,
    })
}

/// One generated rule with the matchers it covers (one domain, or
/// several URL prefixes).
struct RuleGroup {
    matchers: Vec<String>,
    rule: serde_json::Value,
}

/// Group qualifying names by registrable domain into `**.rd` rules.
/// Names without one keep host rules: dropping them would hide what
/// the workspace provably uses.
fn registrable_rules(entries: &[(&String, &ObservedName)]) -> Vec<RuleGroup> {
    let mut by_rd: BTreeMap<String, Vec<(&String, &ObservedName)>> = BTreeMap::new();
    let mut bare = Vec::new();
    for entry in entries {
        if entry.1.registrable.is_empty() {
            bare.push(*entry);
        } else {
            by_rd
                .entry(entry.1.registrable.clone())
                .or_default()
                .push(*entry);
        }
    }
    let mut groups = Vec::new();
    for (rd, members) in by_rd {
        let mut ports = BTreeSet::new();
        let mut hits = 0;
        let mut first_seen = String::new();
        for (_, observed) in &members {
            hits += observed.hits;
            if first_seen.is_empty() || observed.first_seen < first_seen {
                first_seen = observed.first_seen.clone();
            }
            ports.extend(observed.ports.iter().copied());
        }
        let matcher = format!("**.{rd}");
        groups.push(RuleGroup {
            matchers: vec![matcher.clone()],
            rule: serde_json::json!({
                "id": slug_id(&matcher),
                "action": "allow",
                "domains": [matcher],
                "ports": ports.iter().collect::<Vec<_>>(),
                "comment": format!(
                    "learned: {} hits across {} names, first seen {}",
                    hits,
                    members.len(),
                    first_seen,
                ),
            }),
        });
    }
    for (name, observed) in bare {
        groups.push(RuleGroup {
            matchers: vec![name.clone()],
            rule: serde_json::json!({
                "id": slug_id(name),
                "action": "allow",
                "domains": [name],
                "ports": observed.ports.iter().collect::<Vec<_>>(),
                "comment": format!(
                    "learned: {} hits, first seen {} (no registrable domain; kept as host)",
                    observed.hits, observed.first_seen,
                ),
            }),
        });
    }
    groups
}

/// Derive path-prefix URL rules where interception data exists. Names
/// without any observed prefix are reported, not dropped silently:
/// url-prefix granularity cannot speak for uninspected traffic.
fn prefix_rules(
    entries: &[(&String, &ObservedName)],
    excluded: &mut Vec<Excluded>,
) -> Vec<RuleGroup> {
    let mut groups = Vec::new();
    for (name, observed) in entries {
        if observed.url_prefixes.is_empty() {
            excluded.push(Excluded {
                name: (*name).clone(),
                reason: "no intercepted URL data; url-prefix granularity needs interception"
                    .to_string(),
                list: None,
            });
            continue;
        }
        let prefixes: Vec<String> = observed.url_prefixes.iter().cloned().collect();
        groups.push(RuleGroup {
            matchers: prefixes.clone(),
            rule: serde_json::json!({
                "id": slug_id(name),
                "action": "allow",
                "urls": prefixes,
                "ports": observed.ports.iter().collect::<Vec<_>>(),
                "comment": format!(
                    "learned: {} hits on {}, first seen {}",
                    observed.hits, name, observed.first_seen,
                ),
            }),
        });
    }
    groups
}
