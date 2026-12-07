use super::*;

static CA_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

fn ca_lock() -> std::sync::MutexGuard<'static, ()> {
    CA_MUTEX
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// Re-sign the issuing intermediate for the current live host set.
/// Every mutation path (push, snapshot install/remove, policy
/// removal) calls this after updating the gate, so concurrent
/// mutations converge: refreshes serialize on the CA mutex and the
/// last one always sees every completed insert. The CA mutex nests
/// outside the gate snapshot, and callers never hold the gate across
/// this call, so no lock order inverts. CA files are daemon-owned;
/// `netd` only reads them.
pub(crate) fn refresh_issuer_union() {
    let _ca = ca_lock();
    let (state_dir, unions) = {
        let gate = gate_lock();
        (gate.state_dir.clone(), gate.issuer_unions())
    };
    // No state dir recorded means no push or install ever landed, so
    // no intermediate exists to refresh; the first push records it.
    let Some(state_dir) = state_dir else {
        return;
    };
    for (project, union) in &unions {
        let ca_dir = crate::project::project_root(&state_dir, project);
        // Created on first need: a project whose policies never
        // intercept grows no CA files at all. An emptied union with
        // an existing CA still refreshes, so the stale issuer (and
        // its constraints) is removed rather than lingering.
        if union.is_empty() && !enclave_ca::ca_cert_path(&ca_dir).is_file() {
            continue;
        }
        if let Err(error) =
            enclave_ca::ensure_ca(&ca_dir).and_then(|_| enclave_ca::refresh_issuer(&ca_dir, union))
        {
            tracing::error!(
                "issuing intermediate refresh failed for project '{project}' ({} hosts): {error:#}",
                union.len()
            );
        }
    }
}

/// Hosts of the interceptable (https or any-scheme) URL rules in a
/// pushed bundle, as constraint bases. Unparseable entries are
/// skipped: `netd` rejects the bundle itself when it compiles it.
pub(crate) fn bundle_url_hosts(bundle: &RawPolicyBundle) -> Vec<String> {
    use enclave_netpolicy::url::{Scheme, UrlPattern};
    let mut hosts: Vec<String> = bundle
        .layers
        .values()
        .flat_map(|layer| layer.rules.iter())
        .flat_map(|rule| rule.urls.iter())
        .filter_map(|raw| UrlPattern::parse(raw).ok())
        .filter(|pattern| matches!(pattern.scheme, Scheme::Https | Scheme::Any))
        .map(|pattern| pattern.host.base().as_str().to_string())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Interceptable URL hosts in an installed snapshot file, loaded
/// through the same reader `netd` enforces so the union names
/// exactly what enforcement can match.
pub(crate) fn snapshot_url_hosts(path: &Path) -> Vec<String> {
    use enclave_netpolicy::url::Scheme;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(
                "snapshot host scan cannot read {}: {error:#}",
                path.display()
            );
            return Vec::new();
        }
    };
    let entries = match enclave_netpolicy::lists::snapshot::load(&bytes) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!("snapshot host scan cannot load {}: {error}", path.display());
            return Vec::new();
        }
    };
    let mut hosts: Vec<String> = entries
        .iter()
        .filter_map(|entry| match &entry.kind {
            enclave_netpolicy::lists::EntryKind::Url(pattern)
                if matches!(pattern.scheme, Scheme::Https | Scheme::Any) =>
            {
                Some(pattern.host.base().as_str().to_string())
            }
            _ => None,
        })
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}
