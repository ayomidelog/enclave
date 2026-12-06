use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::decide::{decide, EmptyLists, RequestCtx, Tier, Verdict};
use enclave_netpolicy::name::normalize_name;
use enclave_netpolicy::policy::{AdminFlags, DefaultAction, Mode};
use sha2::Digest;

use crate::network::policy::WorkspaceNetworkPolicy;
use crate::network::policy_doc::{self, AppliedBackend, AppliedPolicy, PresetRef};

pub fn set_workspace_network_policy(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    crate::operation::check_cancelled()?;
    set_workspace_network_policy_committed(state_dir, sandbox_selector, workspace_selector, policy)
}

pub fn network_summary(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<serde_json::Value> {
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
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
fn decision_summary(state_dir: &Path, metadata: &super::WorkspaceMetadata) -> serde_json::Value {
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
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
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

/// Marker selecting the monitor resolver. Presence opts the workspace
/// into `netd` monitor DNS; the legacy proxy takes precedence when its
/// policy engages, and then the marker sleeps until the proxy is gone.
pub(crate) fn monitor_marker_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-monitor")
}

pub(crate) fn network_monitor_enabled(workspace_path: &Path) -> bool {
    monitor_marker_path(workspace_path).is_file()
}

/// Opt a workspace into (`on`) or out of monitor DNS. Enabling starts
/// `netd` first and points live resolvers at it only once it is ready, so
/// DNS never points at a resolver that is not up. Refuses workspaces the
/// legacy proxy serves: one resolver owns `resolv.conf`, and enforcement
/// beats observation.
pub(crate) fn set_network_monitor(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    on: bool,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if policy_doc::read_doc(workspace_path)?.is_some() {
        bail!(
            "workspace '{workspace_selector}' has a new-model network policy; \
             change its mode instead of toggling the legacy monitor marker"
        );
    }
    let before = network_monitor_enabled(workspace_path);
    if on {
        let policy = WorkspaceNetworkPolicy::read(workspace_path)?;
        if crate::network::nft::available() && crate::network::nft::requires_proxy(&policy) {
            anyhow::bail!(
                "workspace '{workspace_selector}' is served by the legacy policy DNS proxy; \
                 remove its egress policy before enabling monitor mode"
            );
        }
        crate::network::netd::ensure_running(state_dir)?;
        std::fs::write(monitor_marker_path(workspace_path), "on\n")?;
        if let Some(pid) = metadata
            .runtime_pid
            .filter(|_| metadata.status.is_running())
        {
            let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
            crate::network::dns::provision_netd_resolv_conf(
                &rootfs,
                crate::network::ipam::NETD_IP,
            )?;
        }
    } else {
        let _ = std::fs::remove_file(monitor_marker_path(workspace_path));
        if let Some(pid) = metadata
            .runtime_pid
            .filter(|_| metadata.status.is_running())
        {
            let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
            crate::network::dns::provision_resolv_conf(&rootfs)?;
        }
    }
    crate::operation::set_audit_details(serde_json::json!({
        "monitor_before": before,
        "monitor_after": on,
    }));
    Ok(serde_json::json!({
        "monitor": on,
        "resolver": if on {
            crate::network::ipam::NETD_IP
        } else {
            "default"
        },
        "running": metadata.status.is_running(),
    }))
}

pub(crate) fn reapply_workspace_network_policy(workspace: &super::WorkspaceMetadata) -> Result<()> {
    let policy = WorkspaceNetworkPolicy::read(Path::new(&workspace.workspace_path))?;
    if let Some(pid) = workspace.runtime_pid {
        policy.apply_replacing(pid)?;
    }
    Ok(())
}

/// Store a new-model policy document and apply it live.
///
/// Refuses workspaces with an enforcing legacy policy: two enforcements
/// must never stack silently in either direction (setting a legacy
/// policy over a document refuses symmetrically).
pub fn set_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    bundle: RawPolicyBundle,
    preset: Option<PresetRef>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if WorkspaceNetworkPolicy::read(workspace_path)?.requires_rules() {
        bail!(
            "workspace '{workspace_selector}' has an enforcing legacy network policy; \
             remove it before setting a new-model policy"
        );
    }
    let before = policy_doc::read_doc(workspace_path)?
        .map(|doc| doc.generation.to_string())
        .unwrap_or_else(|| "none".to_string());
    let doc = policy_doc::store_doc(
        state_dir,
        workspace_path,
        bundle,
        preset,
        AdminFlags::default(),
    )?;
    let report = apply_netpolicy_doc(state_dir, &metadata, &doc)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": before,
        "policy_after": report.get("generation"),
    }));
    Ok(report)
}

/// Validate a candidate bundle for the workspace without storing:
/// workspace-layer restriction plus the full governed pipeline, as a
/// report (`valid`, digest, diagnostics). The workspace must exist;
/// nothing is written.
pub fn validate_netpolicy_candidate(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    bundle: RawPolicyBundle,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    for layer in bundle.layers.keys() {
        if !matches!(layer, enclave_netpolicy::policy::Layer::Workspace) {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("layer '{layer:?}' is governed by layer APIs, not the workspace document"),
            ));
        }
    }
    let governance = crate::network::layers::governance_for_workspace(
        state_dir,
        Path::new(&metadata.workspace_path),
    )?;
    let mut report = policy_doc::validate_bundle(
        &bundle,
        state_dir,
        &governance.project,
        governance.template.as_ref(),
    );
    report["workspace"] = serde_json::Value::String(metadata.name.clone());
    Ok(report)
}

/// One hypothetical request to explain: target plus optional method,
/// port, IP, and tier, mirroring the global explain parameters.
pub struct ExplainRequest<'a> {
    pub target: &'a str,
    pub method: Option<&'a str>,
    pub port: Option<u16>,
    pub ip: Option<IpAddr>,
    pub tier: Option<&'a str>,
}

/// Explain a hypothetical request against the workspace's live policy:
/// stored document plus governance, compiled, with pinned list
/// snapshots loaded as real matchers. Needs a stored document; a
/// legacy-only workspace has nothing the engine can evaluate.
pub fn explain_netpolicy_request(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    request: &ExplainRequest<'_>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let doc = policy_doc::read_doc(workspace_path)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            format!(
                "workspace '{workspace_selector}' has no new-model network policy to explain against"
            ),
        )
    })?;
    let mut resolved = doc.bundle.clone();
    let governance = crate::network::layers::governance_for_workspace(state_dir, workspace_path)?;
    crate::network::layers::merge_governance(
        state_dir,
        &mut resolved,
        &governance.project,
        governance.template.as_ref(),
    )?;
    crate::network::profiles::expand_profiles(state_dir, &mut resolved)?;
    crate::network::lists::rewrite_refs_to_exact(state_dir, &mut resolved)?;
    let compiled = policy_doc::compile_for_apply(resolved, AdminFlags::default())?;
    let store = load_pinned_snapshots(state_dir, &compiled.policy)?;
    let ctx = enclave_netpolicy::decide::request_ctx(
        request.target,
        request.method,
        request.port,
        request.ip,
        request.tier,
    )
    .map_err(|error| {
        crate::error::coded(crate::error::ErrorCode::InvalidRequest, error.to_string())
    })?;
    let decision = decide(&compiled.policy, &ctx, &store);
    Ok(serde_json::json!({
        "decision": decision,
        "policy_digest": compiled.report.digest,
        "generation": doc.generation,
    }))
}

/// Load every pinned list snapshot a compiled policy references into
/// a matcher store. Unresolvable pins fail like apply: explain runs
/// the same policy the kernel enforces, never a list-less shadow.
fn load_pinned_snapshots(
    state_dir: &Path,
    policy: &enclave_netpolicy::policy::Policy,
) -> Result<enclave_netpolicy::lists::SnapshotStore> {
    use anyhow::Context;
    let store = enclave_netpolicy::lists::SnapshotStore::new();
    let mut refs = std::collections::BTreeSet::new();
    for layer in policy.layers.values() {
        for list in &layer.lists {
            refs.insert(list.reference.clone());
        }
    }
    for reference in refs {
        let (name, version) =
            crate::network::lists::split_reference(&reference).ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("malformed list reference '{reference}'"),
                )
            })?;
        let resolved =
            crate::network::lists::resolve(state_dir, &name, &version).map_err(|error| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("stored policy no longer resolves: {error:#}"),
                )
            })?;
        let bytes = std::fs::read(&resolved.path)
            .with_context(|| format!("failed to read {}", resolved.path.display()))?;
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("stored list '{reference}' unreadable: {error}"),
            )
        })?;
        let snapshot = enclave_netpolicy::lists::Snapshot::build(&entries).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("stored list '{reference}' unusable: {error}"),
            )
        })?;
        store.install(&name, &version, snapshot);
    }
    Ok(store)
}

/// Save a named policy set for later atomic switching. The bundle
/// validates on save, so `use` only ever swaps in good documents.
pub fn save_netpolicy_profile(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    name: &str,
    bundle: RawPolicyBundle,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let profile = policy_doc::save_profile(
        state_dir,
        workspace_path,
        name,
        bundle,
        AdminFlags::default(),
    )?;
    crate::operation::set_audit_details(serde_json::json!({ "profile": name }));
    Ok(serde_json::json!({
        "profile": profile.name,
        "saved_at": profile.saved_at,
    }))
}

/// Atomically swap the workspace to a saved policy set: the stored
/// document becomes the profile's bundle (generation bumped) and
/// enforcement follows, exactly as if it had been set directly.
pub fn use_netpolicy_profile(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    name: &str,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let profile = policy_doc::read_profile(workspace_path, name)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NotFound,
            format!("workspace '{workspace_selector}' has no network profile '{name}'"),
        )
    })?;
    let mut report = set_netpolicy_doc(
        state_dir,
        sandbox_selector,
        workspace_selector,
        profile.bundle,
        None,
    )?;
    report["profile"] = serde_json::Value::String(name.to_string());
    Ok(report)
}

/// Template drift for the network get response: the pinned template
/// version vs the newest stored, plus whether the pinned version's
/// content moved under its digest. Null when the workspace came from
/// no template. Drift never merges: applies pin the recorded version.
pub(crate) fn template_network_drift(
    state_dir: &Path,
    metadata: &super::WorkspaceMetadata,
) -> serde_json::Value {
    let Some(reference) = metadata.template.as_ref() else {
        return serde_json::Value::Null;
    };
    let latest = super::resolve_template_version(state_dir, &reference.name, "*", None)
        .map(|(_, version)| version)
        .unwrap_or_default();
    let digest_moved = super::get_template(state_dir, &reference.name, &reference.version, None)
        .map(|manifest| {
            !reference.digest.is_empty() && super::manifest_digest(&manifest) != reference.digest
        })
        .unwrap_or(false);
    serde_json::json!({
        "template": reference.name,
        "pinned": reference.version,
        "latest": latest,
        "drifted": !latest.is_empty() && latest != reference.version,
        "digest_moved": digest_moved,
    })
}

/// Drop the new-model document and revert the workspace to the legacy
/// model: enforcement lifts (the old policy, if any, reinstalls), the
/// `netd` entry leaves, and resolv.conf returns to legacy selection.
pub fn clear_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let removed = policy_doc::clear_doc(workspace_path)?;
    if let Some(ip) = metadata
        .assigned_ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
    {
        crate::network::netd::remove_policy(ip);
    }
    if metadata.status.is_running() {
        if let Some(pid) = metadata.runtime_pid {
            let legacy = WorkspaceNetworkPolicy::read(workspace_path)?;
            if legacy.requires_rules() {
                legacy.apply_replacing(pid)?;
            } else if crate::network::nft::available() {
                crate::network::nft::remove(pid)?;
            }
            provision_running_resolv_conf(state_dir, workspace_path, &legacy, pid)?;
        }
    }
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": removed.map(|doc| doc.generation.to_string()).unwrap_or_else(|| "none".to_string()),
        "policy_after": "none",
    }));
    Ok(serde_json::json!({"cleared": true, "running": metadata.status.is_running()}))
}

/// Read-modify-write one stored document: load (requiring it), mutate the
/// bundle, store (validating and bumping the generation), and apply live.
/// Preset provenance survives mutation: it records where the document came
/// from, not byte-equality with the preset.
fn mutate_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    what: &str,
    mutate: impl FnOnce(&mut RawPolicyBundle) -> Result<()>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let existing = policy_doc::read_doc(workspace_path)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            format!(
                "workspace '{workspace_selector}' has no new-model network policy; set one before {what}"
            ),
        )
    })?;
    let mut bundle = existing.bundle.clone();
    mutate(&mut bundle)?;
    let doc = policy_doc::store_doc(
        state_dir,
        workspace_path,
        bundle,
        existing.preset.clone(),
        AdminFlags::default(),
    )?;
    let report = apply_netpolicy_doc(state_dir, &metadata, &doc)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": existing.generation.to_string(),
        "policy_after": report.get("generation"),
    }));
    Ok(report)
}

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

/// Apply the stored document: compile, render, atomic swap, push to
/// `netd`, revoke narrowed flows, record. Stopped workspaces record the
/// intent; the start hook installs it.
pub(crate) fn apply_netpolicy_doc(
    state_dir: &Path,
    metadata: &super::WorkspaceMetadata,
    doc: &policy_doc::PolicyDocument,
) -> Result<serde_json::Value> {
    let running = metadata.status.is_running();
    apply_netpolicy_to_target(
        state_dir,
        ApplyTarget {
            workspace_path: PathBuf::from(&metadata.workspace_path),
            workspace_name: metadata.name.clone(),
            pid: metadata.runtime_pid.filter(|_| running),
            runtime_starttime_ticks: metadata.runtime_starttime_ticks.filter(|_| running),
            assigned_ip: metadata.assigned_ip.clone(),
            running,
            fresh: false,
            rootfs_path: None,
        },
        doc,
    )
}

/// Fully re-apply every documented workspace whose policy includes
/// `profile`, after the profile was replaced. Unlike channel moves
/// (which preserve reference counts), a profile edit can add or drop
/// allow-lists, so `netd`-only repushes would misalign list-set
/// indices — the kernel ruleset re-renders too. Stopped workspaces
/// record intent through the same path applies use; failures log per
/// workspace and never fail the profile write as a whole.
pub(crate) fn reapply_profile_consumers(state_dir: &Path, profile: &str) {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                let includes = doc
                    .bundle
                    .layers
                    .values()
                    .any(|layer| layer.profiles.iter().any(|name| name == profile));
                if includes {
                    found.push((meta.clone(), doc));
                }
            }
        }
        Ok(found)
    });
    for (meta, doc) in found.unwrap_or_default() {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "profile '{profile}' re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
}

/// Fully re-apply every documented workspace after the system layer
/// changed. Governance joins before expansion and compilation, so the
/// kernel ruleset re-renders everywhere; failures log per workspace
/// and never fail the layer write as a whole.
pub(crate) fn reapply_all_documented(state_dir: &Path) {
    reapply_all_documented_count(state_dir);
}

/// Re-apply documented workspaces of one project (project-layer
/// writes ride this); other projects keep running untouched.
pub(crate) fn reapply_project_documented(state_dir: &Path, project: &str) {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            if crate::project::sandbox_project(&entry.metadata) != project {
                continue;
            }
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                found.push((meta.clone(), doc));
            }
        }
        Ok(found)
    });
    for (meta, doc) in found.unwrap_or_default() {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "project layer re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
}

/// Re-apply every documented workspace (system-layer changes ride
/// this), returning how many hold a document. Re-apply is attempted
/// for each; per-workspace failures warn and the rest converge.
pub(crate) fn reapply_all_documented_count(state_dir: &Path) -> usize {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                found.push((meta.clone(), doc));
            }
        }
        Ok(found)
    });
    let found = found.unwrap_or_default();
    let count = found.len();
    for (meta, doc) in found {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "system layer re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
    count
}

pub(crate) fn apply_netpolicy_to_target(
    state_dir: &Path,
    target: ApplyTarget,
    doc: &policy_doc::PolicyDocument,
) -> Result<serde_json::Value> {
    let workspace = target.workspace_name.clone();
    let workspace_path = target.workspace_path.clone();
    let old = policy_doc::read_applied(&workspace_path).ok().flatten();
    let result = apply_inner(state_dir, target, doc);
    emit_apply_outcome(
        state_dir,
        &workspace_path,
        &workspace,
        doc,
        old.as_ref(),
        &result,
    );
    result
}

/// Publish the apply outcome: applied/failed always, mode-changed when
/// the installed mode moved, flows-revoked when revocation cut flows.
/// Silent without a broker (CLI and test paths never install one).
fn emit_apply_outcome(
    state_dir: &Path,
    workspace_path: &Path,
    workspace: &str,
    doc: &policy_doc::PolicyDocument,
    old: Option<&policy_doc::AppliedPolicy>,
    result: &Result<serde_json::Value>,
) {
    let Some(broker) = crate::network::event_broker() else {
        return;
    };
    let sandbox = sandbox_for_workspace(state_dir, workspace_path);
    match result {
        Ok(report) => {
            broker.publish(
                enclave_protocol::EventType::NetworkPolicyApplied,
                sandbox.clone(),
                Some(workspace.to_string()),
                None,
                serde_json::json!({
                    "generation": report.get("generation"),
                    "backend": report.get("backend"),
                    "mode": doc.bundle.mode,
                    "flows_revoked": report.get("flows_revoked"),
                }),
            );
            if let Some(old) = old {
                if old.mode != doc.bundle.mode {
                    broker.publish(
                        enclave_protocol::EventType::NetworkModeChanged,
                        sandbox.clone(),
                        Some(workspace.to_string()),
                        None,
                        serde_json::json!({
                            "from": old.mode,
                            "to": doc.bundle.mode,
                        }),
                    );
                }
            }
            if report
                .get("flows_revoked")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
                > 0
            {
                broker.publish(
                    enclave_protocol::EventType::NetworkFlowsRevoked,
                    sandbox,
                    Some(workspace.to_string()),
                    None,
                    serde_json::json!({ "count": report.get("flows_revoked") }),
                );
            }
        }
        Err(error) => {
            broker.publish(
                enclave_protocol::EventType::NetworkPolicyApplyFailed,
                sandbox,
                Some(workspace.to_string()),
                None,
                serde_json::json!({ "error": format!("{error:#}") }),
            );
        }
    }
}

/// Resolve a workspace path to its sandbox name through the registry.
fn sandbox_for_workspace(state_dir: &Path, workspace_path: &Path) -> Option<String> {
    let wanted = workspace_path.to_string_lossy();
    crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.workspace_path == wanted {
                    hit = Some(sandbox.metadata.name.clone());
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()?
}

fn apply_inner(
    state_dir: &Path,
    target: ApplyTarget,
    doc: &policy_doc::PolicyDocument,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    // Profiles expand daemon-side before compiling, then channels
    // resolve: validation, snapshots, nft, and netd all see exact
    // list pins, while the document keeps the operator's intent.
    let mut resolved = doc.bundle.clone();
    // Governance merges first: system, project, and pinned template
    // layers join before expansion and compilation so every consumer
    // sees one bundle.
    let governance =
        crate::network::layers::governance_for_workspace(state_dir, &target.workspace_path)?;
    crate::network::layers::merge_governance(
        state_dir,
        &mut resolved,
        &governance.project,
        governance.template.as_ref(),
    )?;
    crate::network::profiles::expand_profiles(state_dir, &mut resolved)?;
    crate::network::lists::rewrite_refs_to_exact(state_dir, &mut resolved)?;
    let compiled = policy_doc::compile_for_apply(resolved.clone(), AdminFlags::default()).map_err(
        |error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("stored policy no longer compiles: {error:#}"),
            )
        },
    )?;
    // List references resolve before anything mutates: an unresolvable
    // list or category fails the apply, never half-gates it.
    policy_doc::validate_list_refs(state_dir, &compiled.policy)?;
    let backend = policy_doc::select_backend(&doc.bundle)?;
    apply_with_backend(state_dir, &target, doc, resolved, &compiled, backend)
}

fn apply_with_backend(
    state_dir: &Path,
    target: &ApplyTarget,
    doc: &policy_doc::PolicyDocument,
    resolved_bundle: enclave_netpolicy::compiler::RawPolicyBundle,
    compiled: &enclave_netpolicy::compiler::CompiledPolicy,
    backend: AppliedBackend,
) -> Result<serde_json::Value> {
    let host_local = crate::network::allow_host_local();
    // One probe feeds the ruleset and the resolver push together, so the
    // kernel and `netd` never disagree about the v6 family. Stopped
    // workspaces have no namespace to probe; the start hook re-applies
    // with a live pid and probes then.
    let ipv6_egress = target
        .pid
        .is_some_and(crate::network::veth::ipv6_egress_available);
    // Snapshot the old dynamic sets before the swap replaces them; their
    // attribution comments name which flows the new policy still admits.
    // Fresh namespaces and legacy backends have nothing to snapshot.
    let attribution = match (backend, target.pid, target.fresh) {
        (AppliedBackend::Nft, Some(pid), false) => {
            snapshot_attribution(&target.workspace_path, pid)?
        }
        _ => HashMap::new(),
    };
    let ruleset_digest;
    match backend {
        AppliedBackend::Nft => {
            let script = crate::network::nftgen::ruleset(&crate::network::nftgen::GenInput {
                policy: &compiled.policy,
                netd_ip: crate::network::ipam::NETD_IP
                    .parse()
                    .expect("netd IP is a valid address"),
                ipv6_egress,
                host_local_allowed: host_local,
            });
            ruleset_digest = crate::network::nftgen::digest(&script);
            if let Some(pid) = target.pid {
                crate::network::nftgen::apply(pid, &script)?;
            }
        }
        AppliedBackend::Legacy => {
            let legacy = crate::network::nftgen::legacy_fallback(&compiled.policy, host_local)?;
            ruleset_digest = legacy.digest();
            if let Some(pid) = target.pid {
                legacy.apply_replacing(pid)?;
            }
        }
    }
    // Static DoH networks fill the doh sets in every mode; only
    // Enforce renders readers, so monitor and learn observe unaffected.
    if backend == AppliedBackend::Nft {
        if let Some(pid) = target.pid {
            let (doh_v4, doh_v6) = crate::network::netd::doh_network_elements(state_dir)?;
            crate::network::nft::install_static_elements(
                pid,
                "doh_v4",
                &doh_v4,
                "doh-networks static",
            )?;
            crate::network::nft::install_static_elements(
                pid,
                "doh_v6",
                &doh_v6,
                "doh-networks static",
            )?;
        }
    }
    // Stopped workspaces record the intent; the start hook pushes when
    // the runtime exists, so `netd` never holds entries for the dead.
    //
    // List pins re-resolve just before the push: a channel that moved
    // while the ruleset rendered goes live with this apply instead of
    // losing to a concurrent consumer re-push. Channel moves preserve
    // reference counts, so the rendered nft still fits. A mid-apply
    // breakage falls back to the start-time pins (warned): failing
    // after the kernel updated would split-brain T1 and `netd`.
    let mut fresh_bundle = None;
    let mut fresh_compiled = None;
    let wants_lists = resolved_bundle
        .layers
        .values()
        .any(|layer| !layer.lists.is_empty() || !layer.profiles.is_empty());
    if backend == AppliedBackend::Nft && target.running && wants_lists {
        // Seed from the governed bundle (system layer merged), never
        // the bare document, so a fresh pin set cannot drop governance.
        let mut bundle = resolved_bundle.clone();
        let fresh = (|| -> Result<enclave_netpolicy::compiler::CompiledPolicy> {
            crate::network::profiles::expand_profiles(state_dir, &mut bundle)?;
            crate::network::lists::rewrite_refs_to_exact(state_dir, &mut bundle)?;
            policy_doc::compile_for_apply(bundle.clone(), AdminFlags::default()).map_err(|error| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("stored policy no longer compiles: {error:#}"),
                )
            })
        })();
        match fresh {
            Ok(compiled) => {
                fresh_bundle = Some(bundle);
                fresh_compiled = Some(compiled);
            }
            Err(error) => {
                tracing::warn!("push-time re-resolve failed, keeping start-time pins: {error:#}");
            }
        }
    }
    // What the push (and the applied record below) describe: the fresh
    // pins when they resolved, else the start-time ones.
    let pushed: &enclave_netpolicy::compiler::CompiledPolicy =
        fresh_compiled.as_ref().unwrap_or(compiled);
    if backend == AppliedBackend::Nft && target.running {
        let ip: IpAddr = target
            .assigned_ip
            .as_deref()
            .and_then(|ip| ip.parse().ok())
            .ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    "workspace has no assigned IP; cannot enforce policy without an identity",
                )
            })?;
        // Snapshots before the push: a policy whose lists are not
        // installed never goes live half-gated.
        crate::network::netd::ensure_policy_snapshots(state_dir, &pushed.policy)?;
        let doh = crate::network::netd::ensure_doh_builtin(state_dir)?;
        crate::network::netd::set_policy(
            state_dir,
            ip,
            target.workspace_name.clone(),
            doc.generation,
            fresh_bundle.unwrap_or(resolved_bundle),
            AdminFlags::default(),
            ipv6_egress,
            crate::network::nftgen::rule_ids_in_order(&pushed.policy),
            crate::network::nftgen::list_ids_in_order(&pushed.policy),
            target.pid.map(|pid| (pid, target.runtime_starttime_ticks)),
            Some(doh),
        )?;
    }
    // Revocation runs only under enforcement on a live netns: relaxing to
    // monitor must never terminate anything, fresh namespaces have no
    // flows, and a netns gone mid-apply took its flows with it.
    let mut flows_revoked = 0u64;
    let mut revocation_error = None;
    if pushed.policy.mode == Mode::Enforce {
        if let Some(pid) = target.pid.filter(|_| !target.fresh) {
            if workspace_netns_alive(pid) {
                let condemned = revoke_condemned(&pushed.policy, &attribution, host_local);
                match crate::network::revoke::revoke_where(pid, &condemned) {
                    Ok(report) => {
                        flows_revoked = report.deleted;
                        crate::metrics::network_flows_revoked(
                            &target.workspace_name,
                            flows_revoked,
                        );
                    }
                    Err(error) => {
                        tracing::warn!("flow revocation failed: {error:#}");
                        revocation_error = Some(error.to_string());
                    }
                }
            }
        }
    }
    if let Some(pid) = target.pid {
        let rootfs = target.rootfs_path.clone().unwrap_or_else(|| {
            // /proc/pid/root resolves in the runtime's mount namespace.
            PathBuf::from(format!("/proc/{pid}/root"))
        });
        match backend {
            AppliedBackend::Nft => crate::network::dns::provision_netd_resolv_conf(
                &rootfs,
                crate::network::ipam::NETD_IP,
            )?,
            AppliedBackend::Legacy => crate::network::dns::provision_resolv_conf(&rootfs)?,
        }
        // Attached workspaces (re)gain their project CA bundle on
        // every apply: rotation changes the bundle, and start lands
        // here with the fresh rootfs. A failed injection fails the
        // apply only when the policy actually intercepts (URL rules);
        // otherwise the workspace never consults the bundle, and a
        // warn beats blocking enforcement on trust plumbing.
        match crate::network::ca::inject_if_attached(state_dir, &target.workspace_path, &rootfs) {
            Ok(()) => {}
            Err(error) if pushed.policy.url_projection().is_some() => return Err(error),
            Err(error) => tracing::warn!("CA bundle injection failed: {error:#}"),
        }
    }
    let applied = AppliedPolicy {
        generation: doc.generation,
        bundle_digest: pushed.report.digest.clone(),
        ruleset_digest: ruleset_digest.clone(),
        rule_ids: crate::network::nftgen::rule_ids_in_order(&pushed.policy),
        list_ids: crate::network::nftgen::list_ids_in_order(&pushed.policy),
        mode: pushed.policy.mode,
        backend,
        applied_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    policy_doc::write_applied(&target.workspace_path, &applied)?;
    let mut report = serde_json::json!({
        "generation": doc.generation,
        "bundle_digest": applied.bundle_digest,
        "ruleset_digest": ruleset_digest,
        "backend": backend,
        "running": target.running,
        "ipv6_egress": ipv6_egress,
        "flows_revoked": flows_revoked,
    });
    if let Some(error) = revocation_error {
        report["revocation_error"] = serde_json::Value::String(error);
    }
    Ok(report)
}

/// Snapshot the old dynamic sets as address-to-names attribution for
/// revocation: a flow dies when ANY name that admitted its address now
/// denies it (shared IPs fail closed; survivors re-resolve
/// transparently).
fn snapshot_attribution(workspace_path: &Path, pid: u32) -> Result<HashMap<IpAddr, Vec<String>>> {
    let mut attribution: HashMap<IpAddr, Vec<String>> = HashMap::new();
    let old = policy_doc::read_applied(workspace_path)?;
    let mut sets = vec![crate::network::nftgen::insertion_sets(None)];
    if let Some(old) = old {
        for index in 0..old.rule_ids.len() {
            sets.push(crate::network::nftgen::insertion_sets(Some(index)));
        }
        for index in 0..old.list_ids.len() {
            sets.push(crate::network::nftgen::list_insertion_sets(index));
        }
    }
    for (set_v4, set_v6) in &sets {
        for set in [set_v4, set_v6] {
            for element in crate::network::nft::list_set_elements(pid, set)? {
                let names = attribution.entry(element.addr).or_default();
                if let Some(comment) = element.comment.as_deref() {
                    // Comments render as "name rule-id"; the name is the
                    // first token (domains never contain spaces).
                    if let Some((name, _)) = comment.split_once(' ') {
                        if !names.contains(&name.to_string()) {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(attribution)
}

/// Whether the workspace netns still exists behind `pid`.
fn workspace_netns_alive(pid: u32) -> bool {
    std::fs::metadata(format!("/proc/{pid}/ns/net")).is_ok()
}

/// The revocation predicate: condemn an address when ANY name that
/// admitted it now denies it (fail closed for shared IPs). Unattributed
/// addresses (pre-policy flows, monitor-to-enforce transitions) condemn
/// under default-deny — survivors re-resolve transparently — and decide
/// on the address alone under default-allow, where unknowns keep the
/// flow and only matching CIDR denies kill it.
fn revoke_condemned<'a>(
    policy: &'a enclave_netpolicy::policy::Policy,
    attribution: &'a HashMap<IpAddr, Vec<String>>,
    host_local_allowed: bool,
) -> impl Fn(IpAddr) -> bool + Sync + 'a {
    move |addr| match attribution.get(&addr) {
        Some(names) if !names.is_empty() => names.iter().any(|name| {
            decide_for_revocation(policy, normalize_name(name).ok(), addr, host_local_allowed)
        }),
        _ => {
            policy.effective_default() == DefaultAction::Deny
                || decide_for_revocation(policy, None, addr, host_local_allowed)
        }
    }
}

fn decide_for_revocation(
    policy: &enclave_netpolicy::policy::Policy,
    name: Option<enclave_netpolicy::name::NormalizedName>,
    addr: IpAddr,
    host_local_allowed: bool,
) -> bool {
    let ctx = RequestCtx {
        tier: Tier::T1,
        protocol: None,
        dst_ip: Some(addr),
        dst_port: None,
        name,
        url: None,
        method: None,
        host_local_allowed,
    };
    decide(policy, &ctx, &EmptyLists).verdict == Verdict::Deny
}

pub(crate) fn set_workspace_network_policy_committed(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    policy.validate()?;
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if policy_doc::read_doc(workspace_path)?.is_some() {
        bail!(
            "workspace '{workspace_selector}' has a new-model network policy; \
             remove it before setting a legacy policy"
        );
    }
    let project = crate::project::current();
    if let Ok(catalog) = crate::project::ProjectCatalog::load(state_dir) {
        catalog.network_ceiling(&project).check(policy)?;
    }
    let before = WorkspaceNetworkPolicy::read(workspace_path)
        .map(|previous| previous.digest())
        .unwrap_or_else(|_| "none".to_string());
    policy.write(workspace_path)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": before,
        "policy_after": policy.digest(),
    }));
    crate::network::dns_proxy::invalidate_workspace(&metadata.id);
    if metadata.status.is_running() {
        if let Some(pid) = metadata.runtime_pid {
            if crate::network::nft::available() && crate::network::nft::requires_proxy(policy) {
                crate::network::dns_proxy::ensure_running(state_dir)?;
            }
            policy.apply_replacing(pid)?;
            provision_running_resolv_conf(state_dir, workspace_path, policy, pid)?;
        }
    }
    Ok(())
}

/// Point a running workspace's resolver at whichever legacy DNS owner
/// applies: the policy proxy, the woken monitor marker, or plain host
/// forwarding. New-model workspaces never reach this (their resolver is
/// part of the applied document).
fn provision_running_resolv_conf(
    state_dir: &Path,
    workspace_path: &Path,
    policy: &WorkspaceNetworkPolicy,
    pid: u32,
) -> Result<()> {
    let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
    if crate::network::nft::available() && crate::network::nft::requires_proxy(policy) {
        crate::network::dns::provision_proxy_resolv_conf(
            &rootfs,
            crate::network::ipam::GATEWAY_IP,
        )?;
    } else if network_monitor_enabled(workspace_path) {
        // The marker slept while the proxy owned DNS; wake it now.
        crate::network::netd::ensure_running(state_dir)?;
        crate::network::dns::provision_netd_resolv_conf(&rootfs, crate::network::ipam::NETD_IP)?;
    } else {
        crate::network::dns::provision_resolv_conf(&rootfs)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/workspace/network_policy.rs"]
mod tests;
