use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::super::control::ForwarderStats;
use super::super::enforce::WorkspacePolicy;
use super::super::record::DecisionRecord;

use super::types::{ProxyMode, Shared};

impl Shared {
    /// Interception state, building it on first availability. The
    /// intermediate appears only after the first URL-policy push,
    /// so every flow retries until it exists; the native-roots load
    /// happens once per CA dir and later flows clone the cached
    /// handle. Leaf issuance reads the issuer files per call, so a
    /// re-signed intermediate takes effect without rebuilding this.
    pub(crate) fn interception(
        &self,
        policy: &WorkspacePolicy,
    ) -> Option<Arc<super::super::intercept::TlsInterception>> {
        let dir = policy
            .ca_dir
            .clone()
            .unwrap_or_else(|| self.state_dir.clone());
        let mut tls = self.tls.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(built) = tls.get(&dir) {
            return Some(Arc::clone(built));
        }
        match super::super::intercept::TlsInterception::new(&dir) {
            Ok(built) => {
                let built = Arc::new(built);
                tls.insert(dir, Arc::clone(&built));
                Some(built)
            }
            Err(error) => {
                eprintln!("netd: interception unavailable: {error:#}");
                None
            }
        }
    }

    pub(crate) fn policy_for(&self, peer: &IpAddr) -> Option<Arc<WorkspacePolicy>> {
        self.policies.lock().ok()?.get(peer).cloned()
    }

    pub(crate) fn bump(&self, apply: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            apply(&mut stats);
        }
    }

    /// Record one connection-setup latency (dial or TLS handshake leg)
    /// for the workspace and mode. Failures never reach here: only
    /// successful setups observe, so the histogram reads as setup
    /// cost rather than failure noise.
    pub(crate) fn observe_handshake(&self, workspace: IpAddr, mode: ProxyMode, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let micros = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.bump(|stats| {
            let slot = match stats
                .proxy_handshakes
                .iter_mut()
                .find(|slot| slot.workspace == workspace && slot.mode == mode.as_str())
            {
                Some(slot) => slot,
                None => {
                    stats
                        .proxy_handshakes
                        .push(super::super::control::ProxyHandshake {
                            workspace,
                            mode: mode.as_str().to_string(),
                            count: 0,
                            sum_micros: 0,
                            buckets: [0; super::super::control::HANDSHAKE_BUCKETS.len()],
                        });
                    stats.proxy_handshakes.last_mut().expect("just pushed")
                }
            };
            slot.observe(secs, micros);
        });
    }

    pub(crate) fn emit(&self, record: DecisionRecord) {
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }
}
