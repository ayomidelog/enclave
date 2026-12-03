use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    pub json: bool,
    pub ensure: bool,
    pub operations: bool,
    pub idempotency: bool,
    pub events: bool,
    pub streaming: bool,
    pub pty: bool,
    pub files: bool,
    pub leases: bool,
    pub cancellation: bool,
    pub process_api: bool,
    pub resource_api: bool,
    pub health_detailed: bool,
    pub audit_chain: bool,
    pub templates: bool,
    pub clone: bool,
    pub clone_reflink: bool,
    pub snapshots: bool,
    pub snapshot_diff: bool,
    pub network_policy: bool,
    pub network_fqdn: bool,
    pub projects: bool,
    pub quotas: bool,
    pub plugins: bool,
    pub remote_mtls: bool,
    pub rootless_profile: bool,
    pub idmapped_mounts: bool,
    pub cgroup_v2: bool,
    pub quota_images: bool,
    pub seccomp: bool,
    pub apparmor: bool,
    pub selinux: bool,
    pub iptables_backend: Option<String>,
    pub nftables_backend: bool,
}

impl Capabilities {
    pub fn core() -> Self {
        Self {
            json: true,
            ensure: true,
            operations: true,
            idempotency: true,
            events: true,
            streaming: false,
            pty: false,
            files: true,
            leases: false,
            cancellation: true,
            process_api: false,
            resource_api: true,
            health_detailed: true,
            audit_chain: false,
            templates: false,
            clone: false,
            clone_reflink: false,
            snapshots: true,
            snapshot_diff: false,
            network_policy: false,
            network_fqdn: false,
            projects: false,
            quotas: true,
            plugins: false,
            remote_mtls: false,
            rootless_profile: false,
            idmapped_mounts: false,
            cgroup_v2: false,
            quota_images: false,
            seccomp: false,
            apparmor: false,
            selinux: false,
            iptables_backend: None,
            nftables_backend: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DaemonInfo {
    pub daemon_version: String,
    pub protocol: ProtocolRange,
    pub capabilities: Capabilities,
    pub host: HostInfo,
    pub uptime_secs: u64,
    pub stop_budget_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolRange {
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostInfo {
    pub kernel: String,
    pub distro_agnostic: bool,
}
