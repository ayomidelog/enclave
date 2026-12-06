//! New-model policy documents and applied state, one pair per workspace.
//!
//! `netpolicy.json` is the source of truth the operator (or Enclavefile)
//! writes: a workspace-layer bundle, an optional preset provenance, and a
//! generation that increments on every mutation. `netpolicy-applied.json`
//! is derived state the apply path rewrites: what generation is live in
//! the kernel and `netd`, with the digests the reconciler re-verifies and
//! the rule order the insertion gate maps attribution through.
//!
//! Absence of the document means the old model owns the workspace: nothing
//! here runs, and behavior is byte-identical to before the document
//! existed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use enclave_netpolicy::compiler::{compile, CompileError, CompiledPolicy, RawPolicyBundle};
use enclave_netpolicy::policy::{AdminFlags, Layer, Mode, RawLayerDocument};
use serde::{Deserialize, Serialize};

/// Run a parsed bundle through the governed pipeline and report the
/// verdict: governance merge, profile expansion, list pinning,
/// compile, list validation. Shared by global validate and the
/// per-workspace variant; both answer reports, never request errors.
/// Nothing is written, so validate cannot approve what apply would
/// reject.
pub fn validate_bundle(
    bundle: &RawPolicyBundle,
    state_dir: &Path,
    project: &str,
    template: Option<&RawLayerDocument>,
) -> serde_json::Value {
    let digest = doc_digest(&serde_json::to_value(bundle).unwrap_or(serde_json::Value::Null));
    let mut bundle = bundle.clone();
    // Governance first, like apply: system, project, and template
    // join before anything else, so ceiling breaches report here.
    if let Err(error) = super::layers::merge_governance(state_dir, &mut bundle, project, template) {
        return invalid_report(
            digest,
            "system_layer",
            format!("stored governance unresolvable: {error:#}"),
        );
    }
    if let Err(error) = super::profiles::expand_profiles(state_dir, &mut bundle) {
        return invalid_report(digest, "policy_invalid", error.to_string());
    }
    if let Err(error) = super::lists::rewrite_refs_to_exact(state_dir, &mut bundle) {
        return invalid_report(digest, "policy_invalid", error.to_string());
    }
    let compiled = match compile_for_apply(bundle, AdminFlags::default()) {
        Ok(compiled) => compiled,
        Err(error) => {
            let mut report = invalid_report(digest, "policy_invalid", format!("{error:#}"));
            if let Some(details) = crate::error::details_of(&error) {
                report["details"] = details;
            }
            return report;
        }
    };
    if let Err(error) = validate_list_refs(state_dir, &compiled.policy) {
        return invalid_report(digest, "policy_invalid", format!("{error:#}"));
    }
    serde_json::json!({
        "valid": true,
        "policy_digest": compiled.report.digest,
        "diagnostics": compiled.report.diagnostics,
        "report": compiled.report,
    })
}

/// A failing validation report: one error diagnostic, no compiled report.
pub fn invalid_report(digest: String, code: &str, message: String) -> serde_json::Value {
    serde_json::json!({
        "valid": false,
        "policy_digest": digest,
        "diagnostics": [enclave_netpolicy::compiler::Diagnostic {
            severity: enclave_netpolicy::compiler::Severity::Error,
            code: code.to_string(),
            message,
            rule: None,
        }],
        "report": null,
    })
}

/// Digest of a supplied document. On the success path the compiler's
/// own digest is authoritative; this covers reports about inputs.
pub fn doc_digest(doc: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    let json = serde_json::to_string(doc).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Compile on the apply path: every compile failure is
/// `NETWORK_POLICY_INVALID`, and a ceiling breach carries the
/// `exceeds_ceiling` details (layer, rule, ceiling) the API reports.
pub fn compile_for_apply(bundle: RawPolicyBundle, admin: AdminFlags) -> Result<CompiledPolicy> {
    compile(bundle, admin).map_err(|error| match &error {
        CompileError::CeilingExceeded {
            layer,
            rule,
            ceiling,
        } => crate::error::coded_detailed(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            error.to_string(),
            serde_json::json!({
                "exceeds_ceiling": {
                    "layer": layer,
                    "rule": rule,
                    "ceiling": ceiling,
                },
            }),
        ),
        CompileError::Policy(_) => crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            error.to_string(),
        ),
    })
}

/// The workspace policy document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub bundle: RawPolicyBundle,
    /// Which preset this document was created from, when any. Preset
    /// contents evolve; the recorded version is what drift reports
    /// compare against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<PresetRef>,
    /// Mutation counter: 1 for the first write, plus one per mutation.
    /// `netd` and the insertion gate treat it as the policy epoch.
    pub generation: u64,
}

/// Preset provenance: name plus the content version it was taken from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRef {
    pub name: String,
    pub version: u32,
}

/// A preset that moved under an applied document: the name it was taken
/// from, the version recorded then, and the version shipping now (`None`
/// when the preset no longer exists). The document keeps enforcing what
/// it holds; drift is a report, never a silent upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetDrift {
    pub name: String,
    pub applied_version: u32,
    pub current_version: Option<u32>,
}

/// Resolve a preset name to its bundle plus a provenance ref stamped with
/// the shipping content version.
pub fn resolve_preset(name: &str) -> Result<(RawPolicyBundle, PresetRef)> {
    match enclave_netpolicy::preset::preset(name) {
        Some(found) => Ok((
            (found.bundle)(),
            PresetRef {
                name: found.name.to_string(),
                version: found.version,
            },
        )),
        None => {
            let names: Vec<&str> = enclave_netpolicy::preset::PRESETS
                .iter()
                .map(|preset| preset.name)
                .collect();
            anyhow::bail!(
                "unknown preset '{name}'; known presets: {}",
                names.join(", ")
            )
        }
    }
}

/// Compare a stored document's preset provenance against the shipping
/// presets. `None` means no preset or no movement.
pub fn preset_drift(doc: &PolicyDocument) -> Option<PresetDrift> {
    let stored = doc.preset.as_ref()?;
    match enclave_netpolicy::preset::preset(&stored.name) {
        Some(current) if current.version == stored.version => None,
        Some(current) => Some(PresetDrift {
            name: stored.name.clone(),
            applied_version: stored.version,
            current_version: Some(current.version),
        }),
        None => Some(PresetDrift {
            name: stored.name.clone(),
            applied_version: stored.version,
            current_version: None,
        }),
    }
}

/// What the apply path last installed for a workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedPolicy {
    pub generation: u64,
    /// Digest of the bundle that produced this application.
    pub bundle_digest: String,
    /// Digest of the installed nft script (`legacy` on old backends).
    pub ruleset_digest: String,
    /// Rule ids in generator order (denies first); the insertion gate
    /// maps `netd`'s rule attribution to per-rule sets through this.
    pub rule_ids: Vec<String>,
    /// Allow-list ids (`list:<reference>`) in generator order; the
    /// gate maps list admissions to per-list sets through this.
    /// Defaults empty for older applied files.
    #[serde(default)]
    pub list_ids: Vec<String>,
    pub mode: Mode,
    pub backend: AppliedBackend,
    pub applied_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppliedBackend {
    Nft,
    Legacy,
}

pub fn doc_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy.json")
}

pub fn applied_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-applied.json")
}

fn lock_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy.lock")
}

/// One named policy set inside a workspace definition (hermetic
/// phase switching): a validated workspace-layer bundle the workspace
/// swaps to atomically with `profile use`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProfile {
    pub name: String,
    pub bundle: RawPolicyBundle,
    pub saved_at: String,
}

fn profiles_dir(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-profiles")
}

fn profile_path(workspace_path: &Path, name: &str) -> PathBuf {
    profiles_dir(workspace_path).join(format!("{name}.json"))
}

/// Save (or replace) a named policy set. The bundle validates like a
/// stored document, so `use` can never fail on a saved profile.
pub fn save_profile(
    state_dir: &Path,
    workspace_path: &Path,
    name: &str,
    bundle: RawPolicyBundle,
    admin: AdminFlags,
) -> Result<PolicyProfile> {
    if !super::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    validate_candidate(state_dir, workspace_path, &bundle, admin)?;
    crate::fsutil::with_file_lock(&lock_path(workspace_path), || {
        std::fs::create_dir_all(profiles_dir(workspace_path))?;
        let profile = PolicyProfile {
            name: name.to_string(),
            bundle,
            saved_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };
        let path = profile_path(workspace_path, name);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(&profile)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(profile)
    })
}

/// Read one named policy set, or `None` when the workspace has none
/// by that name.
pub fn read_profile(workspace_path: &Path, name: &str) -> Result<Option<PolicyProfile>> {
    if !super::lists::valid_name(name) {
        anyhow::bail!("invalid profile name '{name}'");
    }
    match std::fs::read(profile_path(workspace_path, name)) {
        Ok(raw) => {
            Ok(Some(serde_json::from_slice(&raw).with_context(|| {
                format!("failed to parse profile '{name}'")
            })?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read profile '{name}'")),
    }
}

/// Every saved policy set name, sorted.
pub fn list_profiles(workspace_path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(profiles_dir(workspace_path)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if super::lists::valid_name(stem) {
            names.push(stem.to_string());
        }
    }
    names.sort();
    names
}

/// Read the workspace document, or `None` when the old model owns it.
pub fn read_doc(workspace_path: &Path) -> Result<Option<PolicyDocument>> {
    let path = doc_path(workspace_path);
    match std::fs::read(&path) {
        Ok(raw) => {
            let doc: PolicyDocument = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            Ok(Some(doc))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

/// Explicit-proxy environment for a workspace: upper- and lowercase
/// `HTTP_PROXY`/`HTTPS_PROXY` pointing at the in-netns listener, plus
/// loopback `NO_PROXY`s. Empty unless the document enables
/// `tls.explicit_proxy` on the nft backend (legacy has no listener).
/// Unreadable documents inject nothing; a concurrent apply racing an
/// exec fails that exec's tools closed (refused) until the push lands.
pub fn explicit_proxy_env(workspace_path: &Path) -> Vec<(String, String)> {
    explicit_proxy_env_with(workspace_path, super::nft::available())
}

/// [`explicit_proxy_env`] with the backend probe injected, so tests do
/// not depend on the host's nftables.
pub(crate) fn explicit_proxy_env_with(
    workspace_path: &Path,
    nft_available: bool,
) -> Vec<(String, String)> {
    let doc = match read_doc(workspace_path) {
        Ok(Some(doc)) => doc,
        _ => return Vec::new(),
    };
    if !doc.bundle.tls.explicit_proxy {
        return Vec::new();
    }
    if !matches!(
        select_backend_with(nft_available, &doc.bundle),
        Ok(AppliedBackend::Nft)
    ) {
        return Vec::new();
    }
    let proxy = format!("http://127.0.0.1:{}", super::ipam::NETD_PROXY_PORT);
    let no_proxy = "localhost,127.0.0.1,::1".to_string();
    vec![
        ("HTTP_PROXY".to_string(), proxy.clone()),
        ("HTTPS_PROXY".to_string(), proxy.clone()),
        ("http_proxy".to_string(), proxy.clone()),
        ("https_proxy".to_string(), proxy),
        ("NO_PROXY".to_string(), no_proxy.clone()),
        ("no_proxy".to_string(), no_proxy),
    ]
}

/// Read the last applied state, or `None` when nothing applied yet.
pub fn read_applied(workspace_path: &Path) -> Result<Option<AppliedPolicy>> {
    let path = applied_path(workspace_path);
    match std::fs::read(&path) {
        Ok(raw) => {
            let applied: AppliedPolicy = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            Ok(Some(applied))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub fn write_applied(workspace_path: &Path, applied: &AppliedPolicy) -> Result<()> {
    let path = applied_path(workspace_path);
    crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(applied)?, 0o600)
        .with_context(|| format!("failed to write {}", path.display()))
}

/// Validate a candidate against the workspace's governance without
/// storing: layer restriction plus the merged compile, so ceiling
/// breaches fail at set/save time instead of surprising at apply.
/// List pins stay apply-time (channels move between store and apply).
pub fn validate_candidate(
    state_dir: &Path,
    workspace_path: &Path,
    bundle: &RawPolicyBundle,
    admin: AdminFlags,
) -> Result<()> {
    validate_for_apply(bundle, admin, Some(state_dir))?;
    let governance = super::layers::governance_for_workspace(state_dir, workspace_path)?;
    let mut governed = bundle.clone();
    super::layers::merge_governance(
        state_dir,
        &mut governed,
        &governance.project,
        governance.template.as_ref(),
    )?;
    let mut expanded = governed;
    super::profiles::expand_profiles(state_dir, &mut expanded).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            error.to_string(),
        )
    })?;
    compile_for_apply(expanded, admin)?;
    Ok(())
}

/// Validate a bundle for application: it must compile, stay within
/// the workspace layer, and use nothing the workspace layer cannot
/// express. Every rejection names the missing piece so the operator
/// knows what will unlock it. `expires_at` passes through to the
/// engine. `expand` names the state dir whose profiles
/// expand before compiling; `None` keeps offline validation strict
/// (profiles in offline bundles fail with the expansion error).
pub fn validate_for_apply(
    bundle: &RawPolicyBundle,
    admin: AdminFlags,
    expand: Option<&Path>,
) -> Result<()> {
    for layer in bundle.layers.keys() {
        if !matches!(layer, Layer::Workspace) {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!(
                    "layer '{layer:?}' is governed by N5 layer APIs, not the workspace document"
                ),
            ));
        }
    }
    // The default sinkhole is served by the proxy's deny path, so it
    // needs SNI-level interception; an explicit address is served by
    // its owner and works at any level.
    if bundle.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole
        && bundle.dns.sinkhole_address.is_none()
        && bundle.enforcement < enclave_netpolicy::rule::EnforcementLevel::Sni
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            "on_deny = sinkhole without sinkhole_address needs enforcement sni (the proxy serves the default), or set an explicit sinkhole_address",
        ));
    }
    let netd_loop: std::net::IpAddr = super::ipam::NETD_IP
        .parse()
        .expect("netd IP is a valid address");
    if bundle
        .dns
        .upstream
        .iter()
        .any(|upstream| *upstream == netd_loop)
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            format!("dns.upstream must not contain the netd address {netd_loop} (forwarding loop)"),
        ));
    }
    for name in &bundle.tls.no_intercept {
        if enclave_netpolicy::pattern::DomainPattern::parse(name).is_err() {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("tls.no_intercept entry '{name}' is not a valid host pattern"),
            ));
        }
    }
    let mut expanded = bundle.clone();
    if let Some(state_dir) = expand {
        super::profiles::expand_profiles(state_dir, &mut expanded).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                error.to_string(),
            )
        })?;
    }
    compile_for_apply(expanded, admin)?;
    Ok(())
}

/// Resolve every list a compiled policy references against the store,
/// validating category selections against recorded tables. Runs at
/// apply (which owns the state dir), not at store: a reference that
/// stops resolving fails the apply closed instead of enforcing
/// half-gated.
pub fn validate_list_refs(
    state_dir: &Path,
    policy: &enclave_netpolicy::policy::Policy,
) -> Result<()> {
    for layer in policy.layers.values() {
        for list in &layer.lists {
            let (name, reference) =
                super::lists::split_reference(&list.reference).ok_or_else(|| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!("malformed list reference '{}'", list.reference),
                    )
                })?;
            let resolved =
                super::lists::resolve(state_dir, &name, &reference).map_err(|error| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!(
                            "unresolvable list reference '{}': {error:#}",
                            list.reference
                        ),
                    )
                })?;
            for wanted in &list.categories {
                if !resolved.categories.contains(wanted) {
                    return Err(crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!("list '{}' has no category '{}'", list.reference, wanted),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Store a new document generation under a workspace lock, so concurrent
/// mutations serialize instead of losing each other's generation bump.
/// Returns the stored document.
pub fn store_doc(
    state_dir: &Path,
    workspace_path: &Path,
    bundle: RawPolicyBundle,
    preset: Option<PresetRef>,
    admin: AdminFlags,
) -> Result<PolicyDocument> {
    validate_candidate(state_dir, workspace_path, &bundle, admin)?;
    crate::fsutil::with_file_lock(&lock_path(workspace_path), || {
        let generation = read_doc(workspace_path)?
            .map(|doc| doc.generation.saturating_add(1))
            .unwrap_or(1)
            .max(1);
        let doc = PolicyDocument {
            bundle,
            preset,
            generation,
        };
        let path = doc_path(workspace_path);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(&doc)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(doc)
    })
}

/// Remove the document and its applied state, returning the document that
/// was there. The caller stops enforcement (revert to the old model).
pub fn clear_doc(workspace_path: &Path) -> Result<Option<PolicyDocument>> {
    crate::fsutil::with_file_lock(&lock_path(workspace_path), || {
        let doc = read_doc(workspace_path)?;
        for path in [doc_path(workspace_path), applied_path(workspace_path)] {
            match std::fs::remove_file(&path) {
                Ok(()) | Err(_) => {}
            }
        }
        Ok(doc)
    })
}

/// Pick the enforcement backend: nft whenever the host offers it,
/// otherwise the legacy translation for CIDRs-only policies and a loud
/// refusal for anything needing dynamic sets.
pub fn select_backend(bundle: &RawPolicyBundle) -> Result<AppliedBackend> {
    select_backend_with(super::nft::available(), bundle)
}

pub(crate) fn select_backend_with(
    nft_available: bool,
    bundle: &RawPolicyBundle,
) -> Result<AppliedBackend> {
    if nft_available {
        return Ok(AppliedBackend::Nft);
    }
    if needs_dynamic_sets(bundle) {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            "domains-based policy needs the nft backend; this host cannot provide dynamic IP sets",
        ));
    }
    Ok(AppliedBackend::Legacy)
}

/// Whether the bundle names any domain or URL matcher (and therefore
/// needs DNS-fed dynamic sets, which only the nft backend provides).
/// List references always need them: allow-lists grant into per-list
/// dynamic sets whatever their entries hold.
pub fn needs_dynamic_sets(bundle: &RawPolicyBundle) -> bool {
    bundle.layers.values().any(|layer| {
        !layer.lists.is_empty()
            || layer
                .rules
                .iter()
                .any(|rule| !rule.domains.is_empty() || !rule.urls.is_empty())
    })
}

#[cfg(test)]
#[path = "../../tests/src/network/policy_doc.rs"]
mod tests;
