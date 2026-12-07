use super::*;

/// Installed snapshots by (list, version), shared across query
/// threads. Installs swap whole snapshots; queries never observe a
/// half-installed list.
#[derive(Debug, Default)]
pub struct SnapshotStore {
    inner: std::sync::RwLock<HashMap<(String, String), std::sync::Arc<Snapshot>>>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(&self, name: &str, version: &str, snapshot: Snapshot) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(
                (name.to_string(), version.to_string()),
                std::sync::Arc::new(snapshot),
            );
        }
    }

    pub fn remove(&self, name: &str, version: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(&(name.to_string(), version.to_string()));
        }
    }

    fn lookup(&self, name: &str, version: &str) -> Option<std::sync::Arc<Snapshot>> {
        self.inner
            .read()
            .ok()?
            .get(&(name.to_string(), version.to_string()))
            .cloned()
    }
}

impl ListMatcher for SnapshotStore {
    fn matches(
        &self,
        reference: &str,
        ctx: &RequestCtx,
        categories: &[String],
        action: Action,
    ) -> Match3 {
        let Some((name, version)) = split_reference(reference) else {
            return Match3::No;
        };
        let Some(snapshot) = self.lookup(&name, &version) else {
            // Missing installs fail closed at apply (the daemon refuses
            // unresolvable references); a query racing an install sees
            // nothing rather than blocking.
            return Match3::No;
        };
        let selection = snapshot.selection_mask(categories);
        // Name and URL entries need their knowledge, mirroring rule
        // matchers: a name that matches nothing answers No (never a
        // provisional grant through an unrelated list), and a URL
        // entry without a request URL stays Unknown only when its
        // host could match the known name. CIDR entries keep the
        // provisional Unknown on a missing IP for the answer
        // collapse.
        if let Some(name) = ctx.name.as_ref() {
            if snapshot.matches_name(name, selection) {
                return Match3::Yes;
            }
        }
        if let Some(url) = ctx.url.as_ref() {
            let raw_ok = action == Action::Deny;
            if snapshot.matches_url(url, selection, raw_ok) {
                return Match3::Yes;
            }
        } else if let Some(name) = ctx.name.as_ref() {
            if snapshot.url_host_maybe_matches(name) {
                return Match3::Unknown;
            }
        }
        if let Some(ip) = ctx.dst_ip {
            if snapshot.matches_ip(ip, selection) {
                return Match3::Yes;
            }
            return Match3::No;
        }
        if snapshot.has_cidrs {
            return Match3::Unknown;
        }
        Match3::No
    }
}
