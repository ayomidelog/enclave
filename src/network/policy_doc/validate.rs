use super::*;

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
    if let Err(error) =
        crate::network::layers::merge_governance(state_dir, &mut bundle, project, template)
    {
        return invalid_report(
            digest,
            "system_layer",
            format!("stored governance unresolvable: {error:#}"),
        );
    }
    if let Err(error) = crate::network::profiles::expand_profiles(state_dir, &mut bundle) {
        return invalid_report(digest, "policy_invalid", error.to_string());
    }
    if let Err(error) = crate::network::lists::rewrite_refs_to_exact(state_dir, &mut bundle) {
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
    let governance = crate::network::layers::governance_for_workspace(state_dir, workspace_path)?;
    let mut governed = bundle.clone();
    crate::network::layers::merge_governance(
        state_dir,
        &mut governed,
        &governance.project,
        governance.template.as_ref(),
    )?;
    let mut expanded = governed;
    crate::network::profiles::expand_profiles(state_dir, &mut expanded).map_err(|error| {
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
    let netd_loop: std::net::IpAddr = crate::network::ipam::NETD_IP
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
        crate::network::profiles::expand_profiles(state_dir, &mut expanded).map_err(|error| {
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
            let (name, reference) = crate::network::lists::split_reference(&list.reference)
                .ok_or_else(|| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!("malformed list reference '{}'", list.reference),
                    )
                })?;
            let resolved =
                crate::network::lists::resolve(state_dir, &name, &reference).map_err(|error| {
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
