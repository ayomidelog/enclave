use super::*;

/// Append a rule to the stored document's workspace layer. A missing id is
/// generated from the rule content; a duplicate id refuses.
pub fn add_netpolicy_rule(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    mut rule: enclave_netpolicy::rule::RawRule,
) -> Result<serde_json::Value> {
    if rule.id.as_deref().is_none_or(|id| id.is_empty()) {
        rule.id = Some(format!("rule-{}", short_rule_hash(&rule)));
    }
    let id = rule.id.clone().unwrap_or_default();
    let mut report = mutate_netpolicy_doc(
        state_dir,
        sandbox_selector,
        workspace_selector,
        "adding rules",
        |bundle| {
            let layer = bundle
                .layers
                .entry(enclave_netpolicy::policy::Layer::Workspace)
                .or_insert_with(|| enclave_netpolicy::policy::RawLayerDocument {
                    default: None,
                    rules: Vec::new(),
                    lists: Vec::new(),
                    profiles: Vec::new(),
                    ceiling: None,
                    ingress: Default::default(),
                });
            if layer
                .rules
                .iter()
                .any(|existing| existing.id.as_deref() == Some(id.as_str()))
            {
                bail!("rule '{id}' already exists; remove it before re-adding");
            }
            layer.rules.push(rule.clone());
            Ok(())
        },
    )?;
    report["rule_id"] = serde_json::Value::String(id);
    Ok(report)
}

/// Remove a rule by id from the stored document's workspace layer.
pub fn remove_netpolicy_rule(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    id: &str,
) -> Result<serde_json::Value> {
    mutate_netpolicy_doc(
        state_dir,
        sandbox_selector,
        workspace_selector,
        "removing rules",
        |bundle| {
            let Some(layer) = bundle
                .layers
                .get_mut(&enclave_netpolicy::policy::Layer::Workspace)
            else {
                bail!("rule '{id}' does not exist");
            };
            let before = layer.rules.len();
            layer.rules.retain(|rule| rule.id.as_deref() != Some(id));
            if layer.rules.len() == before {
                bail!("rule '{id}' does not exist");
            }
            Ok(())
        },
    )
}

/// Switch the stored document's mode (enforce, monitor, or learn).
pub fn set_netpolicy_mode(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    mode: Mode,
) -> Result<serde_json::Value> {
    mutate_netpolicy_doc(
        state_dir,
        sandbox_selector,
        workspace_selector,
        "switching modes",
        |bundle| {
            bundle.mode = mode;
            Ok(())
        },
    )
}

/// Eight hex digits over the rule JSON: stable for identical rules, so a
/// retried add without an id offers the same id (and the duplicate check
/// refuses it) instead of piling up copies.
fn short_rule_hash(rule: &enclave_netpolicy::rule::RawRule) -> String {
    let json = serde_json::to_string(rule).unwrap_or_default();
    let mut hasher = sha2::Sha256::new();
    hasher.update(json.as_bytes());
    format!("{:x}", hasher.finalize())[..8].to_string()
}

/// Where one application lands: the workspace directory, its live
/// runtime when there is one, and whether the netns is fresh (start)
/// with nothing to snapshot or revoke. `rootfs_path` provisions the
/// resolver directly at start (the runtime root may not be mounted
/// under /proc yet); live updates resolve through /proc instead.
pub(crate) struct ApplyTarget {
    pub workspace_path: PathBuf,
    pub workspace_name: String,
    pub pid: Option<u32>,
    /// Starttime validating the pid against reuse. `None` on the attach
    /// path, whose pid is a just-spawned child that cannot be stale.
    pub runtime_starttime_ticks: Option<u64>,
    pub assigned_ip: Option<String>,
    pub running: bool,
    pub fresh: bool,
    pub rootfs_path: Option<PathBuf>,
}
