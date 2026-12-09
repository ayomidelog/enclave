use super::*;

/// Locate the `enclave-netd` binary: explicit override, beside the current
/// executable (including the `deps/` layout under `cargo test`), else PATH.
pub fn netd_binary() -> PathBuf {
    if let Some(path) = std::env::var_os(NETD_BINARY_ENV).map(PathBuf::from) {
        return path;
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(NETD_BINARY_NAME);
            if sibling.is_file() {
                return sibling;
            }
            if dir.file_name().is_some_and(|name| name == "deps") {
                if let Some(profile) = dir.parent() {
                    let candidate = profile.join(NETD_BINARY_NAME);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    if let Some(found) = search_path(NETD_BINARY_NAME) {
        return found;
    }
    PathBuf::from(NETD_BINARY_NAME)
}

fn search_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// Upstream resolvers for `netd`: the host's, minus `netd` itself (a host
/// that resolves through the monitor address would otherwise loop).
pub(crate) fn netd_upstreams() -> Result<Vec<SocketAddr>> {
    let avoid = format!("{NETD_IP}:53")
        .parse::<SocketAddr>()
        .expect("netd addr");
    let upstreams: Vec<SocketAddr> = crate::network::dns::resolver_ips()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, NETD_PORT))
        .filter(|upstream| *upstream != avoid)
        .collect();
    if upstreams.is_empty() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            "no upstream resolvers for enclave-netd (host resolv.conf is empty or loops back)",
        ));
    }
    Ok(upstreams)
}

/// Assign the resolver address to the bridge if it is not there yet.
pub(crate) fn ensure_netd_address() -> Result<()> {
    let output = HostCommand::new("ip")
        .args(["addr", "show", "dev", crate::network::bridge::BRIDGE_NAME])
        .run()
        .context("failed to inspect bridge addresses")?;
    if output.stdout_text().contains(&format!("inet {NETD_IP}/")) {
        return Ok(());
    }
    if let Err(error) = HostCommand::new("ip")
        .args([
            "addr",
            "add",
            &format!("{NETD_IP}/32"),
            "dev",
            crate::network::bridge::BRIDGE_NAME,
        ])
        .run_checked()
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            format!("failed to assign {NETD_IP} to the bridge: {error:#}"),
        ));
    }
    Ok(())
}
