use super::*;

impl WorkspaceNetworkPolicy {
    pub fn apply(&self, pid: u32) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        if crate::network::nft::available() {
            let resolved = self.resolved_for_nft()?;
            return crate::network::nft::apply(self, &resolved, pid);
        }
        let resolved = self.resolved()?;
        self.apply_resolved(pid, &resolved)
    }

    /// Resolve what the nft ruleset needs: everything outside proxy mode, or
    /// only the deny rules when the proxy owns the allows.
    fn resolved_for_nft(&self) -> Result<Self> {
        if crate::network::nft::requires_proxy(self) {
            self.resolved_deny_only()
        } else {
            self.resolved()
        }
    }

    pub fn apply_resolved(&self, pid: u32, resolved: &Self) -> Result<()> {
        if !self.requires_rules() {
            return Ok(());
        }
        ensure_iptables_limits_supported(resolved)?;
        let script = resolved.restore_script();
        let output = HostCommand::new("iptables-restore")
            .arg("--noflush")
            .netns(pid)
            .stdin(script.into_bytes())
            .run()
            .context("failed to apply workspace network policy")?;
        if !output.success() {
            bail!(
                "iptables-restore failed for workspace network policy ({}): {}",
                output.status,
                output.stderr_text().trim()
            );
        }
        Ok(())
    }

    pub fn apply_replacing(&self, pid: u32) -> Result<()> {
        if crate::network::nft::available() {
            if !self.requires_rules() {
                crate::network::nft::remove(pid)?;
                return self.clear_iptables_chains(pid);
            }
            let resolved = self.resolved_for_nft()?;
            crate::network::nft::apply(self, &resolved, pid)?;
            return self.clear_iptables_chains(pid);
        }
        let resolved = self.resolved()?;
        self.apply_resolved_replacing(pid, &resolved)
    }

    pub fn apply_resolved_replacing(&self, pid: u32, resolved: &Self) -> Result<()> {
        if crate::network::nft::available() {
            return crate::network::nft::apply(self, resolved, pid);
        }
        apply_iptables_splice(resolved, pid)
    }

    /// Remove stale iptables chains after the nft backend takes over.
    ///
    /// A policy change must not leave two generations of enforcement behind,
    /// whatever installed the old one. This calls the iptables splice
    /// directly: routing through the backend dispatch would apply the empty
    /// cleanup policy over nft and wipe the ruleset it just installed.
    fn clear_iptables_chains(&self, pid: u32) -> Result<()> {
        if crate::network::nat::detect_iptables().is_err() {
            return Ok(());
        }
        let empty = Self {
            default: PolicyDefault::Allow,
            ..Self::default()
        };
        apply_iptables_splice(&empty, pid)
    }
}

/// The iptables backend cannot rate-limit bytes (xt_limit/hashlimit count
/// packets). Refuse rather than silently unenforce an egress_bps limit the
/// operator believes is active; max_connections renders via connlimit.
fn ensure_iptables_limits_supported(policy: &WorkspaceNetworkPolicy) -> Result<()> {
    if policy.limits.egress_bps.is_some() {
        bail!("limits.egress_bps requires the nftables backend; iptables has no byte-rate limiter");
    }
    Ok(())
}

fn apply_iptables_splice(resolved: &WorkspaceNetworkPolicy, pid: u32) -> Result<()> {
    ensure_iptables_limits_supported(resolved)?;
    let saved = HostCommand::new("iptables-save")
        .args(["-t", "filter"])
        .netns(pid)
        .output_cap(crate::network::nat::RULE_DUMP_CAP)
        .run_checked()
        .context("failed to read the workspace filter table")?;
    let script = splice_ruleset(&saved.stdout_text(), &resolved.chain_section());
    let output = HostCommand::new("iptables-restore")
        .netns(pid)
        .stdin(script.into_bytes())
        .run()
        .context("failed to replace the workspace network policy")?;
    if !output.success() {
        bail!(
            "iptables-restore failed for workspace network policy ({}): {}",
            output.status,
            output.stderr_text().trim()
        );
    }
    Ok(())
}

pub(crate) fn splice_ruleset(saved: &str, section: &str) -> String {
    let mut script = String::from("*filter\n");
    for line in saved.lines() {
        let line = line.trim();
        if line == "COMMIT"
            || line == "*filter"
            || line.starts_with(":ENCLAVE_")
            || line.starts_with("-A ENCLAVE_")
            || line.contains("-j ENCLAVE_")
        {
            continue;
        }
        script.push_str(line);
        script.push('\n');
    }
    script.push_str(section);
    if !section.is_empty() && !section.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("COMMIT\n");
    script
}
