//! Learn aggregation: what a workspace actually talks to.
//!
//! Learn (and monitor) mode relays everything while recording what
//! would have denied. This module aggregates those decision records
//! per workspace into observed names with verdicts, T3 ports, and
//! first/last sightings, and generates candidate allow rules and list
//! text from the aggregate. Aggregation reads the decision log on
//! demand, so there is no second store to drift from it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::decide::Tier;

/// Cap for names carried in one aggregate; the log window itself is
/// the outer bound, and callers truncate to their `top` below this.
const AGGREGATE_NAME_CAP: usize = 4096;
/// Sample IPs kept per name: recognition context, not enumeration.
const SAMPLE_IPS: usize = 3;
/// Ports are meaningless past this many distinct values per name.
const PORT_CAP: usize = 16;
/// URL prefixes kept per name: derivation context, not enumeration.
const PREFIX_CAP: usize = 16;

/// One observed name: verdicts, T3 destination ports, sightings.
#[derive(Debug, Clone, Default)]
pub struct ObservedName {
    pub hits: u64,
    pub allowed: u64,
    pub denied: u64,
    pub would_deny: u64,
    pub ports: BTreeSet<u16>,
    pub first_seen: String,
    pub last_seen: String,
    pub sample_ips: Vec<String>,
    /// Registrable domain (`example.com` for `a.b.example.com`),
    /// empty when the name does not normalize.
    pub registrable: String,
    /// Transports seen (`tcp`, `udp`), tiers seen (`T2`, `T3`).
    pub protocols: BTreeSet<String>,
    pub tiers: BTreeSet<String>,
    /// URL path-prefix patterns from intercepted requests
    /// (`https://host/first-segment/**`), for url-prefix granularity.
    pub url_prefixes: BTreeSet<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

impl ObservedName {
    fn observe(&mut self, record: &DecisionRecord) {
        self.hits += 1;
        match record.verdict {
            RecordVerdict::Allow => self.allowed += 1,
            RecordVerdict::Deny => self.denied += 1,
            RecordVerdict::WouldDeny => self.would_deny += 1,
        }
        // Only T3 ports name real destinations; T2 ports are the
        // upstream resolver's 53.
        if record.tier == Tier::T3 {
            if let Some(port) = record.dst_port {
                if self.ports.len() < PORT_CAP {
                    self.ports.insert(port);
                }
            }
        }
        if self.first_seen.is_empty() || record.ts < self.first_seen {
            self.first_seen = record.ts.clone();
        }
        if record.ts > self.last_seen {
            self.last_seen = record.ts.clone();
        }
        for answer in &record.answers {
            if self.sample_ips.len() >= SAMPLE_IPS {
                break;
            }
            if !self.sample_ips.contains(answer) {
                self.sample_ips.push(answer.clone());
            }
        }
        if let Some(protocol) = record.protocol {
            self.protocols
                .insert(format!("{protocol:?}").to_ascii_lowercase());
        }
        self.tiers.insert(format!("{:?}", record.tier));
        if self.registrable.is_empty() {
            if let Some(name) = record.name.as_deref() {
                if let Ok(normalized) = enclave_netpolicy::name::normalize_name(name) {
                    if let Some(registrable) =
                        enclave_netpolicy::psl::registrable_domain(&normalized)
                    {
                        self.registrable = registrable.to_string();
                    }
                }
            }
        }
        if let Some(url) = record.url.as_deref() {
            if self.url_prefixes.len() < PREFIX_CAP {
                if let Some(prefix) = url_prefix_pattern(url) {
                    self.url_prefixes.insert(prefix);
                }
            }
        }
        self.bytes_out += record.bytes_out.unwrap_or(0);
        self.bytes_in += record.bytes_in.unwrap_or(0);
    }
}

/// Reduce an intercepted request URL to a path-prefix pattern:
/// scheme, host, and first path segment, with `/**` below it. `None`
/// when the URL does not parse (nothing to derive a rule from).
fn url_prefix_pattern(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let mut pattern = format!("{}://{host}", parsed.scheme());
    match parsed
        .path_segments()
        .and_then(|mut segments| segments.next())
    {
        Some(first) if !first.is_empty() => {
            pattern.push('/');
            pattern.push_str(first);
            pattern.push_str("/**");
        }
        _ => pattern.push_str("/**"),
    }
    Some(pattern)
}

/// Aggregate decision records into per-name observations, newest
/// names first by hit count. Records without a name (bare IP flows)
/// do not aggregate: learn suggests name rules, not address rules.
pub fn aggregate(records: &[DecisionRecord]) -> BTreeMap<String, ObservedName> {
    let mut names: BTreeMap<String, ObservedName> = BTreeMap::new();
    for record in records {
        let Some(name) = record.name.as_deref() else {
            continue;
        };
        if !names.contains_key(name) && names.len() >= AGGREGATE_NAME_CAP {
            continue;
        }
        names.entry(name.to_string()).or_default().observe(record);
    }
    names
}

/// Render one observation for show/generate responses.
pub fn render_observed(name: &str, observed: &ObservedName) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "registrable_domain": observed.registrable,
        "hits": observed.hits,
        "allowed": observed.allowed,
        "denied": observed.denied,
        "would_deny": observed.would_deny,
        "ports": observed.ports.iter().collect::<Vec<_>>(),
        "protocols": observed.protocols.iter().collect::<Vec<_>>(),
        "tiers_seen": observed.tiers.iter().collect::<Vec<_>>(),
        "first_seen": observed.first_seen,
        "last_seen": observed.last_seen,
        "sample_ips": observed.sample_ips,
        "url_prefixes": observed.url_prefixes.iter().collect::<Vec<_>>(),
        "bytes_out": observed.bytes_out,
        "bytes_in": observed.bytes_in,
    })
}

/// Sort aggregate entries by hits descending, names ascending.
pub fn by_hits(aggregate: &BTreeMap<String, ObservedName>) -> Vec<(&String, &ObservedName)> {
    let mut entries: Vec<_> = aggregate.iter().collect();
    entries.sort_by(|left, right| {
        right
            .1
            .hits
            .cmp(&left.1.hits)
            .then_with(|| left.0.cmp(right.0))
    });
    entries
}

/// A rule id from a name: lowercase alphanumerics and dashes.
/// Collisions across names are the operator's review step, not a
/// silent rename: generation never invents suffixes.
pub fn slug_id(name: &str) -> String {
    let mut slug = String::from("learn-");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            slug.push(byte.to_ascii_lowercase() as char);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    while slug.len() > 6 && slug.ends_with('-') {
        slug.pop();
    }
    slug.truncate(64);
    slug
}

/// Candidate generation filter: which verdicts count as "the
/// workspace uses this name".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateVerdict {
    /// Every observed name, whatever its verdict.
    Any,
    Allow,
    Deny,
    WouldDeny,
}

impl GenerateVerdict {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "any" => Some(Self::Any),
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "would_deny" => Some(Self::WouldDeny),
            _ => None,
        }
    }

    fn hits(&self, observed: &ObservedName) -> u64 {
        match self {
            Self::Any => observed.hits,
            Self::Allow => observed.allowed,
            Self::Deny => observed.denied,
            Self::WouldDeny => observed.would_deny,
        }
    }
}

/// Rule derivation width: one rule per hostname (strictest), one
/// `**.registrable` per registrable domain (broader), or path-prefix
/// URL rules where interception data exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Granularity {
    #[default]
    Host,
    RegistrableDomain,
    UrlPrefix,
}

impl Granularity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "host" => Some(Self::Host),
            "registrable-domain" => Some(Self::RegistrableDomain),
            "url-prefix" => Some(Self::UrlPrefix),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::RegistrableDomain => "registrable-domain",
            Self::UrlPrefix => "url-prefix",
        }
    }
}

/// One loaded exclusion list: names it matches never generate rules.
pub struct ExcludeList {
    pub reference: String,
    snapshot: enclave_netpolicy::lists::Snapshot,
}

impl ExcludeList {
    fn matches(&self, name: &str) -> bool {
        enclave_netpolicy::name::normalize_name(name)
            .map(|normalized| self.snapshot.matches_name(&normalized, None))
            .unwrap_or(false)
    }
}

/// Candidate generation knobs: verdict filter, hit floor, output cap,
/// derivation width, sibling-merge threshold, and exclusion lists.
pub struct GenerateOptions<'a> {
    pub verdict: GenerateVerdict,
    pub min_hits: u64,
    pub top: usize,
    pub granularity: Granularity,
    /// Collapse sibling subdomains into `*.parent` once this many
    /// siblings qualify (host granularity only).
    pub merge: Option<usize>,
    pub exclude: &'a [ExcludeList],
}

impl Default for GenerateOptions<'_> {
    fn default() -> Self {
        Self {
            verdict: GenerateVerdict::Any,
            min_hits: 1,
            top: 100,
            granularity: Granularity::Host,
            merge: None,
            exclude: &[],
        }
    }
}

/// One name the output left out, and why.
struct Excluded {
    name: String,
    reason: String,
    list: Option<String>,
}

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

/// Read the workspace's window and aggregate it. `limit` bounds the
/// log scan; `top` bounds the rendered names.
pub fn show_workspace(
    state_dir: &Path,
    sandbox: Option<&str>,
    workspace: &str,
    limit: usize,
    top: usize,
) -> serde_json::Value {
    let records =
        super::decision_log::read_recent(state_dir, sandbox, Some(workspace), None, 0, limit);
    let aggregate = aggregate(&records);
    let names: Vec<serde_json::Value> = by_hits(&aggregate)
        .into_iter()
        .take(top.max(1))
        .map(|(name, observed)| render_observed(name, observed))
        .collect();
    let total_hits: u64 = aggregate.values().map(|observed| observed.hits).sum();
    serde_json::json!({
        "workspace": workspace,
        "total_names": aggregate.len(),
        "total_hits": total_hits,
        "names": names,
    })
}

/// One workspace generation request: where to read, what counts,
/// and how to derive.
pub struct GenerateRequest<'a> {
    pub sandbox: Option<&'a str>,
    pub workspace: &'a str,
    pub verdict: GenerateVerdict,
    pub min_hits: u64,
    pub limit: usize,
    pub top: usize,
    pub granularity: Granularity,
    pub merge: Option<usize>,
    /// Lists (`name` or `name@ref`) whose matches never generate;
    /// unknown lists fail the call rather than silently generating
    /// against an empty exclusion.
    pub exclude: &'a [String],
}

/// Read the workspace's window and generate candidates from it.
pub fn generate_workspace(
    state_dir: &Path,
    request: &GenerateRequest<'_>,
) -> Result<serde_json::Value, String> {
    let mut loaded = Vec::with_capacity(request.exclude.len());
    for reference in request.exclude {
        loaded.push(load_exclude(state_dir, reference)?);
    }
    let records = super::decision_log::read_recent(
        state_dir,
        request.sandbox,
        Some(request.workspace),
        None,
        0,
        request.limit,
    );
    let aggregate = aggregate(&records);
    let options = GenerateOptions {
        verdict: request.verdict,
        min_hits: request.min_hits,
        top: request.top,
        granularity: request.granularity,
        merge: request.merge,
        exclude: &loaded,
    };
    let mut generated = generate(&aggregate, &options);
    generated["workspace"] = serde_json::Value::String(request.workspace.to_string());
    Ok(generated)
}

/// Load one exclusion list: latest version for a bare name, the
/// pinned channel or version after `@`.
fn load_exclude(state_dir: &Path, reference: &str) -> Result<ExcludeList, String> {
    let (name, pinned) = match reference.split_once('@') {
        Some((name, pinned)) => (name, Some(pinned)),
        None => (reference, None),
    };
    let resolved = match pinned {
        Some(version) => super::lists::resolve(state_dir, name, version),
        None => resolve_latest(state_dir, name),
    }
    .map_err(|error| format!("exclusion list '{reference}' unusable: {error:#}"))?;
    let bytes = std::fs::read(&resolved.path)
        .map_err(|error| format!("exclusion list '{reference}' unreadable: {error}"))?;
    let entries = enclave_netpolicy::lists::snapshot::load(&bytes)
        .map_err(|error| format!("exclusion list '{reference}' corrupt: {error}"))?;
    let snapshot = enclave_netpolicy::lists::Snapshot::build(&entries)
        .map_err(|error| format!("exclusion list '{reference}' unusable: {error}"))?;
    Ok(ExcludeList {
        reference: reference.to_string(),
        snapshot,
    })
}

/// Resolve a bare list name to its highest-numbered version.
fn resolve_latest(state_dir: &Path, name: &str) -> anyhow::Result<super::lists::ResolvedSnapshot> {
    let manifest = super::lists::read_manifest(state_dir, name)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let latest = manifest
        .versions
        .keys()
        .max_by_key(|version| version.parse::<u64>().unwrap_or(0))
        .ok_or_else(|| anyhow::anyhow!("list '{name}' has no versions"))?;
    super::lists::resolve(state_dir, name, latest)
}

/// Render generated rules as a TOML policy fragment for review.
/// Comments carry the counts and sightings; the fragment never
/// applies itself — the operator reviews it into a real document.
pub fn render_fragment(rules: &[serde_json::Value]) -> String {
    let mut out = String::from("# Generated policy fragment. Review before use: generation\n# suggests allows, it never applies them.\n");
    for rule in rules {
        out.push_str("\n[[rule]]\n");
        if let Some(comment) = rule.get("comment").and_then(|value| value.as_str()) {
            for line in comment.lines() {
                out.push_str(&format!("# {line}\n"));
            }
        }
        for key in ["id", "action"] {
            if let Some(value) = rule.get(key).and_then(|value| value.as_str()) {
                out.push_str(&format!("{key} = \"{value}\"\n"));
            }
        }
        for key in ["domains", "urls"] {
            if let Some(values) = rule.get(key).and_then(|value| value.as_array()) {
                if values.is_empty() {
                    continue;
                }
                let list = values
                    .iter()
                    .filter_map(|value| value.as_str())
                    .map(|value| format!("\"{value}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("{key} = [{list}]\n"));
            }
        }
        if let Some(ports) = rule.get("ports").and_then(|value| value.as_array()) {
            if !ports.is_empty() {
                let list = ports
                    .iter()
                    .filter_map(|value| value.as_u64())
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("ports = [{list}]\n"));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "../../tests/src/network/learn.rs"]
mod tests;
