use super::*;

/// Render the atomic replacement script for `nft -f`.
///
/// Deny rules render before allow rules in every layer, mirroring the
/// engine's deny-anywhere-first order; within an action, rules render in
/// layer authority then document order. Domain and URL matchers enter as
/// DNS-fed dynamic sets (nothing to match by address at T1); CIDR
/// matchers enter as static interval sets.
///
/// The script opens with `destroy`, not `flush`: `flush table` keeps set
/// definitions *and their elements*, so a removed rule's sets would
/// linger and a later rule reusing the index would inherit its
/// addresses. `destroy` drops everything; `-f` stays atomic either way,
/// and destroying a missing table succeeds, so first applies need no
/// pre-creation.
pub fn ruleset(input: &GenInput<'_>) -> String {
    let policy = input.policy;
    let footprints = footprints(policy);
    let list_sets = list_ids_in_order(policy).len();
    let mut script = format!("destroy table inet {TABLE}\ntable inet {TABLE} {{\n");
    render_sets(&mut script, &footprints, list_sets, input);
    render_dstnat(&mut script, &footprints, list_sets, input);
    render_filter(&mut script, &footprints, list_sets, input);
    script.push_str("}\n");
    script
}

/// The content digest recorded at apply and re-verified by the reconciler.
pub fn digest(script: &str) -> String {
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(script.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Install a generated ruleset inside the workspace netns, replacing the
/// table atomically. The kernel applies the file transactionally: on any
/// error the old ruleset is untouched and the caller reports
/// `NETWORK_POLICY_APPLY_FAILED` with the nft diagnostic.
pub fn apply(pid: u32, script: &str) -> Result<()> {
    let output = HostCommand::new("nft")
        .args(["-f", "-"])
        .netns(pid)
        .stdin(script.as_bytes().to_vec())
        .run()
        .context("failed to apply the workspace nft ruleset")?;
    if !output.success() {
        return Err(crate::error::coded_detailed(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "nft -f failed for workspace network policy ({}): {}",
                output.status,
                output.stderr_text().trim()
            ),
            serde_json::json!({ "pid": pid }),
        ));
    }
    Ok(())
}
