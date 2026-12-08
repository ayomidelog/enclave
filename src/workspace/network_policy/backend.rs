use super::*;

pub(crate) fn apply_inner(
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

pub(crate) fn apply_with_backend(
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
                // Revocation judges against the same pinned snapshots the
                // push installed; without them list-admitted flows read as
                // denied and die on every apply. If the pins cannot load,
                // skip revocation rather than condemn on a list-less guess.
                match load_pinned_snapshots(state_dir, &pushed.policy) {
                    Ok(store) => {
                        let condemned =
                            revoke_condemned(&pushed.policy, &store, &attribution, host_local);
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
                    Err(error) => {
                        tracing::warn!("flow revocation skipped, snapshots unavailable: {error:#}");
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
