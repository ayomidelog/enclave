//! The decision log store: ring buffer plus durable JSONL sink.
//!
//! The `netd` supervisor ingests records here. Ingest stamps attribution
//! the enforcer cannot know: a daemon-wide sequence number and the
//! sandbox/workspace that own the querier's source IP. Reads serve
//! `network log` newest-first; the JSONL file keeps history across daemon
//! restarts with coarse rotation (one backup generation).

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use enclave_netd::record::{DecisionRecord, RecordVerdict};

/// Parse a `verdict` filter value. Both the HTTP and dispatch frontends
/// share this so they reject the same strings.
pub fn parse_verdict(raw: &str) -> Result<RecordVerdict, String> {
    match raw {
        "allow" => Ok(RecordVerdict::Allow),
        "deny" => Ok(RecordVerdict::Deny),
        "would_deny" => Ok(RecordVerdict::WouldDeny),
        other => Err(format!(
            "verdict must be allow, deny, or would_deny (found '{other}')"
        )),
    }
}

/// Exact names match exactly; a leading `*.` matches the apex and below.
pub fn matches_name(name: Option<&str>, pattern: &str) -> bool {
    let Some(name) = name else {
        return false;
    };
    match pattern.strip_prefix("*.") {
        Some(suffix) => name == suffix || name.ends_with(&format!(".{suffix}")),
        None => name == pattern,
    }
}

/// Aggregate one window of records: verdict totals, top names, rule hits.
/// Rule hits are empty until enforcement attributes rules.
pub fn summarize(records: &[DecisionRecord], top: usize) -> serde_json::Value {
    summarize_with(records, top, &[], &[])
}

/// Parse a window bound shared by log and report reads: `7d`/`12h`/
/// `30m`/`90s` durations back from now, an RFC3339 timestamp, or
/// epoch seconds.
pub fn parse_window_since(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, String> {
    let invalid = || format!("bad 'since' value '{raw}'");
    if let Ok(epoch) = raw.parse::<i64>() {
        return chrono::DateTime::from_timestamp(epoch, 0).ok_or_else(invalid);
    }
    if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Ok(ts.to_utc());
    }
    let (digits, unit) = raw.split_at(raw.len().saturating_sub(1));
    let amount: i64 = digits.parse().map_err(|_| invalid())?;
    let seconds = match unit {
        "s" => Some(amount),
        "m" => amount.checked_mul(60),
        "h" => amount.checked_mul(3600),
        "d" => amount.checked_mul(86_400),
        _ => None,
    }
    .ok_or_else(invalid)?;
    Ok(chrono::Utc::now() - chrono::Duration::seconds(seconds.max(0)))
}

/// Aggregate records with policy context: per-name counts with bytes,
/// per-rule hits, plus the policy's rules and allow-lists that never
/// hit in the window (removal candidates). `rules` carries
/// (rule id, layer); `lists` carries allow-list references.
pub fn summarize_with(
    records: &[DecisionRecord],
    top: usize,
    rules: &[(String, String)],
    lists: &[String],
) -> serde_json::Value {
    let mut by_name: std::collections::BTreeMap<String, (u64, u64, u64, u64)> =
        std::collections::BTreeMap::new();
    let mut by_rule: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut hit_lists: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let (mut allowed, mut denied, mut would_deny) = (0u64, 0u64, 0u64);
    for entry in records {
        match entry.verdict {
            RecordVerdict::Allow => allowed += 1,
            RecordVerdict::Deny => denied += 1,
            RecordVerdict::WouldDeny => would_deny += 1,
        }
        if let Some(name) = entry.name.as_deref() {
            let slot = by_name.entry(name.to_string()).or_insert((0, 0, 0, 0));
            slot.0 += 1;
            if entry.verdict == RecordVerdict::Deny {
                slot.1 += 1;
            }
            slot.2 += entry.bytes_out.unwrap_or(0);
            slot.3 += entry.bytes_in.unwrap_or(0);
        }
        if let Some(rule) = entry.rule_id.as_deref() {
            *by_rule.entry(rule.to_string()).or_insert(0) += 1;
        }
        if let Some(list) = entry.list.as_deref() {
            hit_lists.insert(list);
        }
    }
    let mut top_names: Vec<serde_json::Value> = by_name
        .iter()
        .map(|(name, (count, denied, bytes_out, bytes_in))| {
            serde_json::json!({
                "name": name,
                "count": count,
                "allowed": count - denied,
                "denied": denied,
                "bytes_out": bytes_out,
                "bytes_in": bytes_in,
            })
        })
        .collect();
    top_names.sort_by(|left, right| {
        right["count"]
            .as_u64()
            .cmp(&left["count"].as_u64())
            .then_with(|| left["name"].as_str().cmp(&right["name"].as_str()))
    });
    top_names.truncate(top.max(1));
    let mut rule_hits: Vec<serde_json::Value> = by_rule
        .iter()
        .map(|(rule, hits)| serde_json::json!({ "rule_id": rule, "hits": hits }))
        .collect();
    rule_hits.sort_by(|left, right| {
        right["hits"]
            .as_u64()
            .cmp(&left["hits"].as_u64())
            .then_with(|| left["rule_id"].as_str().cmp(&right["rule_id"].as_str()))
    });
    let unused_rules: Vec<serde_json::Value> = rules
        .iter()
        .filter(|(id, _)| !by_rule.contains_key(id.as_str()))
        .map(|(id, layer)| serde_json::json!({ "rule_id": id, "layer": layer }))
        .collect();
    let never_hit_lists: Vec<&String> = lists
        .iter()
        .filter(|reference| !hit_lists.contains(reference.as_str()))
        .collect();
    serde_json::json!({
        "total": records.len(),
        "allowed": allowed,
        "denied": denied,
        "would_deny": would_deny,
        "top_names": top_names,
        "rules": rule_hits,
        "unused_rules": unused_rules,
        "never_hit_lists": never_hit_lists,
    })
}

const RING_CAP: usize = 4096;
const ROTATE_BYTES: u64 = 64 * 1024 * 1024;
const ATTRIBUTION_TTL_SECS: u64 = 30;

/// A store instance. The daemon uses the module singleton ([`ingest`],
/// [`read_recent`]); tests build throwaway instances over temp paths.
pub struct DecisionStore {
    path: PathBuf,
    ring_cap: usize,
    rotate_bytes: u64,
    ring: VecDeque<DecisionRecord>,
    next_seq: u64,
}

impl DecisionStore {
    pub fn open(path: PathBuf, ring_cap: usize, rotate_bytes: u64) -> Self {
        Self {
            path,
            ring_cap,
            rotate_bytes,
            ring: VecDeque::new(),
            next_seq: 1,
        }
    }

    /// Stamp `seq`, push to the ring, and append to the JSONL file.
    /// Attribution fields must already be filled by the caller.
    pub fn push(&mut self, mut record: DecisionRecord) -> anyhow::Result<u64> {
        let seq = self.next_seq;
        self.next_seq += 1;
        record.seq = Some(seq);
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        rotate_if_needed(&self.path, self.rotate_bytes)?;
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        self.ring.push_back(record);
        while self.ring.len() > self.ring_cap {
            self.ring.pop_front();
        }
        Ok(seq)
    }

    /// Newest-first, filtered by sandbox, workspace name, and verdict.
    pub fn read(
        &self,
        sandbox: Option<&str>,
        workspace: Option<&str>,
        verdict: Option<RecordVerdict>,
        since_seq: u64,
        limit: usize,
    ) -> Vec<DecisionRecord> {
        self.ring
            .iter()
            .rev()
            .filter(|entry| entry.seq.unwrap_or(0) > since_seq)
            .filter(|entry| sandbox.is_none_or(|name| entry.sandbox.as_deref() == Some(name)))
            .filter(|entry| workspace.is_none_or(|name| entry.workspace.as_deref() == Some(name)))
            .filter(|entry| verdict.is_none_or(|verdict| entry.verdict == verdict))
            .take(limit.max(1))
            .cloned()
            .collect()
    }

    /// The oldest `limit` entries after `since_seq`, in ascending seq
    /// order. Streaming from a cursor must page this way: `read` returns
    /// the newest window, so advancing the cursor to its max silently
    /// skips any backlog older than the window.
    pub fn read_after(
        &self,
        sandbox: Option<&str>,
        workspace: Option<&str>,
        verdict: Option<RecordVerdict>,
        since_seq: u64,
        limit: usize,
    ) -> Vec<DecisionRecord> {
        self.ring
            .iter()
            .filter(|entry| entry.seq.unwrap_or(0) > since_seq)
            .filter(|entry| sandbox.is_none_or(|name| entry.sandbox.as_deref() == Some(name)))
            .filter(|entry| workspace.is_none_or(|name| entry.workspace.as_deref() == Some(name)))
            .filter(|entry| verdict.is_none_or(|verdict| entry.verdict == verdict))
            .take(limit.max(1))
            .cloned()
            .collect()
    }
}

fn rotate_if_needed(path: &Path, rotate_bytes: u64) -> anyhow::Result<()> {
    let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if size < rotate_bytes {
        return Ok(());
    }
    let backup = path.with_extension("log.1");
    let _ = std::fs::remove_file(&backup);
    std::fs::rename(path, &backup)?;
    Ok(())
}

struct Attribution {
    project: String,
    sandbox: String,
    workspace: String,
    fetched_at: Instant,
}

struct StoreState {
    store: DecisionStore,
    state_dir: PathBuf,
    attribution: HashMap<IpAddr, Attribution>,
}

static STATE: OnceLock<Mutex<StoreState>> = OnceLock::new();

fn state_for(state_dir: &Path) -> &'static Mutex<StoreState> {
    STATE.get_or_init(|| {
        Mutex::new(StoreState {
            store: DecisionStore::open(
                state_dir.join("network").join("decisions.log"),
                RING_CAP,
                ROTATE_BYTES,
            ),
            state_dir: state_dir.to_path_buf(),
            attribution: HashMap::new(),
        })
    })
}

fn lock(state_dir: &Path) -> std::sync::MutexGuard<'static, StoreState> {
    state_for(state_dir)
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// Ingest one record from `netd`: attribute, sequence, store.
pub fn ingest(state_dir: &Path, mut record: DecisionRecord) -> anyhow::Result<u64> {
    let mut guard = lock(state_dir);
    if let Some(client) = record.client_ip {
        if let Some(names) = attribute(&mut guard, client) {
            record.project = Some(names.0);
            record.sandbox = Some(names.1);
            record.workspace = Some(names.2);
        }
    }
    observe_metrics(&record);
    guard.store.push(record)
}

/// Feed the Prometheus counters from one attributed record. Series
/// stay unattributed-safe: records the registry cannot place still
/// count, under empty project/workspace labels.
fn observe_metrics(record: &DecisionRecord) {
    let project = record.project.as_deref().unwrap_or("");
    let workspace = record.workspace.as_deref().unwrap_or("");
    let tier = format!("{:?}", record.tier);
    let verdict = wire_label(&record.verdict);
    let reason = wire_label(&record.reason);
    crate::metrics::network_decision(
        project,
        workspace,
        &tier,
        &verdict,
        &reason,
        record.rule_id.as_deref(),
    );
    if matches!(record.tier, enclave_netpolicy::decide::Tier::T2) {
        crate::metrics::network_dns_query(
            project,
            workspace,
            &verdict,
            record.upstream_ms.map(std::time::Duration::from_millis),
        );
    }
}

/// The serde wire string of a snake_case label enum.
fn wire_label(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Read stored records newest-first. `state_dir` selects the singleton on
/// first use; later calls with a different dir keep the original store.
pub fn read_recent(
    state_dir: &Path,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    verdict: Option<RecordVerdict>,
    since_seq: u64,
    limit: usize,
) -> Vec<DecisionRecord> {
    lock(state_dir)
        .store
        .read(sandbox, workspace, verdict, since_seq, limit)
}

/// Ascending page after `since_seq`; see [`Store::read_after`].
pub fn read_after(
    state_dir: &Path,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    verdict: Option<RecordVerdict>,
    since_seq: u64,
    limit: usize,
) -> Vec<DecisionRecord> {
    lock(state_dir)
        .store
        .read_after(sandbox, workspace, verdict, since_seq, limit)
}

fn attribute(state: &mut StoreState, client: IpAddr) -> Option<(String, String, String)> {
    if let Some(cached) = state.attribution.get(&client) {
        if cached.fetched_at.elapsed().as_secs() < ATTRIBUTION_TTL_SECS {
            return Some((
                cached.project.clone(),
                cached.sandbox.clone(),
                cached.workspace.clone(),
            ));
        }
    }
    // The registry is keyed by sandbox, but only the workspace record knows
    // its assigned IP, so attribution scans for the matching address. The
    // 30s cache above keeps this off the per-query hot path. Project comes
    // from the sandbox's membership file, defaulting to the default project.
    let found = crate::registry::with_registry(&state.state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(&client.to_string()) {
                    hit = Some((
                        crate::project::sandbox_project(&sandbox.metadata),
                        sandbox.metadata.name.clone(),
                        workspace.name.clone(),
                    ));
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()??;
    state.attribution.insert(
        client,
        Attribution {
            project: found.0.clone(),
            sandbox: found.1.clone(),
            workspace: found.2.clone(),
            fetched_at: Instant::now(),
        },
    );
    Some(found)
}

#[cfg(test)]
#[path = "../../tests/src/network/decision_log.rs"]
mod tests;
