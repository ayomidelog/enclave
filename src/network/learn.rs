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

use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::decide::Tier;

/// Cap for names carried in one aggregate; the log window itself is
/// the outer bound, and callers truncate to their `top` below this.
const AGGREGATE_NAME_CAP: usize = 4096;
/// Sample IPs kept per name: recognition context, not enumeration.
const SAMPLE_IPS: usize = 3;
/// Ports are meaningless past this many distinct values per name.
const PORT_CAP: usize = 16;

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
    }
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
        "hits": observed.hits,
        "allowed": observed.allowed,
        "denied": observed.denied,
        "would_deny": observed.would_deny,
        "ports": observed.ports.iter().collect::<Vec<_>>(),
        "first_seen": observed.first_seen,
        "last_seen": observed.last_seen,
        "sample_ips": observed.sample_ips,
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

/// Generate candidate names, plain list text, and allow rules from an
/// aggregate: names matching the verdict filter with at least
/// `min_hits`, sorted by matching hits. Rules carry observed T3
/// ports; names without T3 sightings generate portless rules.
pub fn generate(
    aggregate: &BTreeMap<String, ObservedName>,
    verdict: GenerateVerdict,
    min_hits: u64,
    top: usize,
) -> serde_json::Value {
    let mut entries: Vec<(&String, &ObservedName)> = aggregate
        .iter()
        .filter(|(_, observed)| verdict.hits(observed) >= min_hits.max(1))
        .collect();
    entries.sort_by(|left, right| {
        verdict
            .hits(right.1)
            .cmp(&verdict.hits(left.1))
            .then_with(|| left.0.cmp(right.0))
    });
    entries.truncate(top.max(1));
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    let mut text = names.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    let rules: Vec<serde_json::Value> = entries
        .iter()
        .map(|(name, observed)| {
            serde_json::json!({
                "id": slug_id(name),
                "action": "allow",
                "domains": [name],
                "ports": observed.ports.iter().collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({
        "names": names,
        "text": text,
        "rules": rules,
    })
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

/// Read the workspace's window and generate candidates from it.
pub fn generate_workspace(
    state_dir: &Path,
    sandbox: Option<&str>,
    workspace: &str,
    verdict: GenerateVerdict,
    min_hits: u64,
    limit: usize,
    top: usize,
) -> serde_json::Value {
    let records =
        super::decision_log::read_recent(state_dir, sandbox, Some(workspace), None, 0, limit);
    let aggregate = aggregate(&records);
    let mut generated = generate(&aggregate, verdict, min_hits, top);
    generated["workspace"] = serde_json::Value::String(workspace.to_string());
    generated
}

#[cfg(test)]
#[path = "../../tests/src/network/learn.rs"]
mod tests;
