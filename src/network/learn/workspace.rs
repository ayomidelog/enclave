use super::*;

/// Read the workspace's window and aggregate it. `limit` bounds the
/// log scan; `top` bounds the rendered names.
pub fn show_workspace(
    state_dir: &Path,
    sandbox: Option<&str>,
    workspace: &str,
    limit: usize,
    top: usize,
) -> serde_json::Value {
    let records = crate::network::decision_log::read_recent(
        state_dir,
        sandbox,
        Some(workspace),
        None,
        0,
        limit,
    );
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
    let records = crate::network::decision_log::read_recent(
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
        Some(version) => crate::network::lists::resolve(state_dir, name, version),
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
fn resolve_latest(
    state_dir: &Path,
    name: &str,
) -> anyhow::Result<crate::network::lists::ResolvedSnapshot> {
    let manifest = crate::network::lists::read_manifest(state_dir, name)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let latest = manifest
        .versions
        .keys()
        .max_by_key(|version| version.parse::<u64>().unwrap_or(0))
        .ok_or_else(|| anyhow::anyhow!("list '{name}' has no versions"))?;
    crate::network::lists::resolve(state_dir, name, latest)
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
