use super::*;

/// A validated list name: lowercase alphanumerics plus `.`, `_`, `-`
/// (no slashes, so names cannot escape the store directory).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// Built-in DoH endpoint names: answers for these feed the T1 doh
/// sets, so DoH stays blocked even when a policy allows the name.
pub const BUILTIN_DOH_NAMES: &str = "doh-endpoints";
/// Built-in DoH network addresses: installed into the T1 doh sets at
/// every apply, so hardcoded-IP DoH dials drop without a lookup.
pub const BUILTIN_DOH_NETWORKS: &str = "doh-networks";
/// Built-in cloud metadata hostnames: always denied (the engine
/// hardcodes the addresses; this list makes the denial explicit).
pub const BUILTIN_CLOUD_METADATA_NAMES: &str = "cloud-metadata";
/// Built-in cloud metadata addresses: deny beside the names to cover
/// direct-IP dials that never resolve.
pub const BUILTIN_CLOUD_METADATA_NETWORKS: &str = "cloud-metadata-networks";
/// Built-in local-use names: denied so public names resolving into
/// private space cannot pass as local traffic.
pub const BUILTIN_LOCAL_NAMES: &str = "local-names";
/// Built-in package registry domains: the names behind the preset of
/// the same name, for allow-list references in custom policies.
pub const BUILTIN_PACKAGE_REGISTRIES: &str = "package-registries";
/// Channel the built-ins resolve through; seeding repairs it when an
/// operator tampers with it, so applies never fail on built-ins.
pub const BUILTIN_CHANNEL: &str = "stable";

/// Whether `name` is a built-in list. Built-ins seed from embedded
/// content and refuse operator mutation (CRUD guards on this).
pub fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        BUILTIN_DOH_NAMES
            | BUILTIN_DOH_NETWORKS
            | BUILTIN_CLOUD_METADATA_NAMES
            | BUILTIN_CLOUD_METADATA_NETWORKS
            | BUILTIN_LOCAL_NAMES
            | BUILTIN_PACKAGE_REGISTRIES
    )
}

fn builtin_source(name: &str) -> Option<(ListFormat, &'static str)> {
    match name {
        BUILTIN_DOH_NAMES => Some((ListFormat::Plain, include_str!("builtin/doh_endpoints.txt"))),
        BUILTIN_DOH_NETWORKS => Some((ListFormat::Cidr, include_str!("builtin/doh_networks.txt"))),
        BUILTIN_CLOUD_METADATA_NAMES => Some((
            ListFormat::Plain,
            include_str!("builtin/cloud_metadata.txt"),
        )),
        BUILTIN_CLOUD_METADATA_NETWORKS => Some((
            ListFormat::Cidr,
            include_str!("builtin/cloud_metadata_networks.txt"),
        )),
        BUILTIN_LOCAL_NAMES => Some((
            ListFormat::Wildcard,
            include_str!("builtin/local_names.txt"),
        )),
        BUILTIN_PACKAGE_REGISTRIES => Some((
            ListFormat::Plain,
            include_str!("builtin/package_registries.txt"),
        )),
        _ => None,
    }
}

/// Embedded built-in content for tests (drift pins, parse checks).
#[cfg(test)]
pub fn builtin_text(name: &str) -> Option<&'static str> {
    builtin_source(name).map(|(_, text)| text)
}

/// Ensure the built-in list `name` exists in the store and resolve it
/// through its channel. Seeds version 1 from embedded content on first
/// use; later calls only repair a tampered channel, never recompile,
/// so the seeded bytes stay byte-stable under the running binary.
pub fn ensure_builtin(state_dir: &Path, name: &str) -> Result<ResolvedSnapshot> {
    let (format, text) =
        builtin_source(name).ok_or_else(|| anyhow::anyhow!("'{name}' is not a built-in list"))?;
    if read_manifest(state_dir, name)?.is_none() {
        compile_version(state_dir, name, format, text, true)?;
        set_channel(state_dir, name, BUILTIN_CHANNEL, "1")?;
    }
    match resolve(state_dir, name, BUILTIN_CHANNEL) {
        Ok(resolved) => Ok(resolved),
        Err(_) => {
            let manifest = read_manifest(state_dir, name)?
                .ok_or_else(|| anyhow::anyhow!("built-in list '{name}' vanished mid-seed"))?;
            let latest = manifest
                .versions
                .keys()
                .filter_map(|version| version.parse::<u64>().ok())
                .max()
                .ok_or_else(|| anyhow::anyhow!("built-in list '{name}' has no versions"))?;
            tracing::warn!(
                "built-in list '{name}' channel repaired to version {latest}; operator edits to built-ins are not honored"
            );
            set_channel(state_dir, name, BUILTIN_CHANNEL, &latest.to_string())?;
            resolve(state_dir, name, BUILTIN_CHANNEL)
        }
    }
}
