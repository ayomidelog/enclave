use super::*;

pub fn network_summary(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<serde_json::Value> {
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let policy = WorkspaceNetworkPolicy::read(Path::new(&metadata.workspace_path))?;
    let backend = if crate::network::nft::available() {
        "nft"
    } else {
        "iptables"
    };
    let counters = match metadata.runtime_pid {
        Some(pid) if metadata.status.is_running() => WorkspaceNetworkPolicy::read_counters(pid)?,
        _ => crate::network::nft::Counters::default(),
    };
    let decisions = decision_summary(state_dir, &metadata);
    Ok(serde_json::json!({
        "backend": backend,
        "preset": policy.preset,
        "default": policy.default,
        "requires_rules": policy.requires_rules(),
        "requires_proxy": crate::network::nft::requires_proxy(&policy),
        "proxy_running": crate::network::dns_proxy::is_running(),
        "running": metadata.status.is_running(),
        "counters": {
            "allowed_packets": counters.allowed_packets,
            "allowed_bytes": counters.allowed_bytes,
            "denied_packets": counters.denied_packets,
            "denied_bytes": counters.denied_bytes,
            "ingress_denied": crate::network::publish::ingress_denied_total(),
        },
        "decisions": decisions,
    }))
}

/// Decision aggregates over the workspace's window, with the stored
/// document's rules and allow-lists for unused/never-hit reporting.
/// Legacy-only workspaces aggregate without policy context.
fn decision_summary(
    state_dir: &Path,
    metadata: &crate::workspace::WorkspaceMetadata,
) -> serde_json::Value {
    let entries = crate::network::decision_log::read_recent(
        state_dir,
        None,
        Some(&metadata.name),
        None,
        0,
        usize::MAX,
    );
    let doc = policy_doc::read_doc(Path::new(&metadata.workspace_path))
        .ok()
        .flatten();
    let Some(doc) = doc else {
        return crate::network::decision_log::summarize(&entries, 20);
    };
    let mut rules = Vec::new();
    let mut lists = Vec::new();
    for (layer, document) in &doc.bundle.layers {
        let layer = format!("{layer:?}").to_ascii_lowercase();
        for rule in &document.rules {
            if let Some(id) = rule.id.as_deref() {
                rules.push((id.to_string(), layer.clone()));
            }
        }
        for list in &document.lists {
            if list.action == enclave_netpolicy::rule::Action::Allow {
                lists.push(list.reference.clone());
            }
        }
    }
    crate::network::decision_log::summarize_with(&entries, 20, &rules, &lists)
}

/// Workspace log filters: verdict and name patterns, a `since`
/// window bound, a sequence floor, and a cap.
pub struct LogFilter<'a> {
    pub verdict: Option<enclave_netd::record::RecordVerdict>,
    pub name: Option<&'a str>,
    pub since: Option<&'a str>,
    pub since_seq: u64,
    pub limit: usize,
}

pub fn network_log(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    filter: &LogFilter<'_>,
) -> Result<serde_json::Value> {
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    // One history for both models: legacy proxy verdicts ingest into
    // the decision store, so this read serves every workspace.
    let sandbox = sandbox_for_workspace(state_dir, Path::new(&metadata.workspace_path));
    let entries = crate::network::decision_log::read_recent(
        state_dir,
        sandbox.as_deref(),
        Some(&metadata.name),
        filter.verdict,
        filter.since_seq,
        usize::MAX,
    );
    let entries = filter_log_window(entries, filter.since)?;
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|entry| {
            filter.name.is_none_or(|pattern| {
                crate::network::decision_log::matches_name(entry.name.as_deref(), pattern)
            })
        })
        .take(filter.limit.clamp(1, 500))
        .collect();
    Ok(serde_json::to_value(entries)?)
}

/// Keep records at or after a `since` bound (durations like `7d`,
/// RFC3339, or epoch seconds). `None` keeps everything.
fn filter_log_window(
    entries: Vec<enclave_netd::record::DecisionRecord>,
    since: Option<&str>,
) -> Result<Vec<enclave_netd::record::DecisionRecord>> {
    let Some(raw) = since else {
        return Ok(entries);
    };
    let cutoff = parse_log_since(raw)?;
    Ok(entries
        .into_iter()
        .filter(|entry| {
            chrono::DateTime::parse_from_rfc3339(&entry.ts)
                .map(|ts| ts >= cutoff)
                .unwrap_or(false)
        })
        .collect())
}

fn parse_log_since(raw: &str) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    crate::network::decision_log::parse_window_since(raw)
        .map(|ts| ts.into())
        .map_err(|message| anyhow::anyhow!("{message}"))
}
