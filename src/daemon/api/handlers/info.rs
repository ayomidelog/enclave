use super::*;

pub(super) fn daemon_info(env: &Env<'_>) -> Result<Value, ApiError> {
    let mut capabilities = Capabilities::core();
    capabilities.cgroup_v2 = crate::doctor::cgroup_v2_available();
    capabilities.quota_images = crate::doctor::disk_backend_available();
    capabilities.idmapped_mounts = crate::doctor::idmapped_mounts_available();
    capabilities.seccomp = true;
    capabilities.events = true;
    if crate::doctor::iptables_available() {
        capabilities.iptables_backend = Some(iptables_backend());
    }
    capabilities.streaming = true;
    capabilities.pty = true;
    capabilities.leases = true;
    capabilities.process_api = true;
    capabilities.templates = true;
    capabilities.network_policy = crate::doctor::iptables_available();
    capabilities.network_fqdn = capabilities.network_policy;
    capabilities.nftables_backend = crate::network::nft::available();
    // The full policy surface needs the nft backend; the legacy path
    // enforces CIDR policy only.
    let full = capabilities.nftables_backend;
    capabilities.network_dns = full;
    capabilities.network_sni = full;
    capabilities.network_url = full;
    capabilities.network_lists = full;
    capabilities.network_learn = full;
    capabilities.network_ingress = full;
    capabilities.network_ipv6 = full;
    capabilities.network_ca = full;
    capabilities.network_explicit_proxy = full;
    capabilities.remote_mtls = env.config.tls.is_some();
    capabilities.health_detailed = true;
    capabilities.audit_chain = true;
    capabilities.clone = true;
    capabilities.clone_reflink = false;
    capabilities.snapshot_diff = true;
    capabilities.projects = true;
    capabilities.plugins = true;
    capabilities.apparmor = env.config.workspace_apparmor_profile.is_some();
    capabilities.selinux = env.config.workspace_selinux_label.is_some();
    let info = DaemonInfo {
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol: enclave_protocol::version::supported_range(),
        capabilities,
        host: HostInfo {
            kernel: kernel_release(),
            distro_agnostic: true,
        },
        uptime_secs: env.services.started_at.elapsed().as_secs(),
        stop_budget_ms: super::super::super::shutdown::stop_budget().as_millis() as u64,
    };
    serde_json::to_value(info).map_err(internal)
}

pub(super) fn iptables_backend() -> String {
    std::fs::read_link("/etc/alternatives/iptables")
        .ok()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| name.contains("nft") || name.contains("legacy"))
        .map(|name| {
            if name.contains("nft") {
                "nft".to_string()
            } else {
                "legacy".to_string()
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}

pub(super) fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}
