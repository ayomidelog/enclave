use super::*;

impl WorkspaceNetworkPolicy {
    /// Read the allowed/denied packet and byte counters for a running workspace.
    ///
    /// The nft backend sums its tagged verdict rules; the iptables backend
    /// parses the chain counters. A workspace without enforcement reads zeros.
    pub fn read_counters(pid: u32) -> Result<crate::network::nft::Counters> {
        if crate::network::nft::available() {
            return crate::network::nft::read_counters(pid);
        }
        let mut counters = crate::network::nft::Counters::default();
        for chain in ["ENCLAVE_EGRESS", "ENCLAVE_INGRESS"] {
            let output = HostCommand::new("iptables")
                .args(["-t", "filter", "-L", chain, "-v", "-x", "-n"])
                .netns(pid)
                .output_cap(crate::network::nat::RULE_DUMP_CAP)
                .run()
                .with_context(|| format!("failed to read iptables chain {chain}"))?;
            if !output.success() {
                if output
                    .stderr_text()
                    .contains("No chain/target/match by that name")
                {
                    continue;
                }
                bail!(
                    "iptables -L {chain} failed ({}): {}",
                    output.status,
                    output.stderr_text().trim()
                );
            }
            add_iptables_counters(&mut counters, &output.stdout_text());
        }
        Ok(counters)
    }

    pub fn write(&self, workspace_path: &Path) -> Result<()> {
        let path = policy_path(workspace_path);
        crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(self)?, 0o600)
            .with_context(|| format!("failed to write {}", path.display()))
    }

    pub fn read(workspace_path: &Path) -> Result<Self> {
        let path = policy_path(workspace_path);
        match std::fs::read(&path) {
            Ok(raw) => {
                let policy: Self = serde_json::from_slice(&raw)
                    .with_context(|| format!("failed to parse {}", path.display()))?;
                policy.validate()?;
                Ok(policy)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
        }
    }

    /// The content digest recorded in audit entries for before/after proof.
    pub fn digest(&self) -> String {
        let rendered =
            serde_json::to_string(self).unwrap_or_else(|_| "\"unserializable\"".to_string());
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest;
        hasher.update(rendered.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

fn policy_path(workspace_path: &Path) -> std::path::PathBuf {
    workspace_path.join("network-policy.json")
}

pub(crate) fn add_iptables_counters(counters: &mut crate::network::nft::Counters, listing: &str) {
    for line in listing.lines().skip(2) {
        let mut fields = line.split_whitespace();
        let (Some(packets), Some(bytes), Some(target)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let packets: u64 = packets.parse().unwrap_or(0);
        let bytes: u64 = bytes.parse().unwrap_or(0);
        match target {
            "ACCEPT" => {
                counters.allowed_packets += packets;
                counters.allowed_bytes += bytes;
            }
            "DROP" => {
                counters.denied_packets += packets;
                counters.denied_bytes += bytes;
            }
            _ => {}
        }
    }
}
