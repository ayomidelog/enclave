//! Refresh state for policies whose egress rules contain DNS names.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct FqdnCache {
    fingerprints: Mutex<HashMap<String, String>>,
}

impl FqdnCache {
    pub fn needs_refresh(&self, workspace_id: &str, fingerprint: &str) -> bool {
        self.fingerprints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(workspace_id)
            .is_none_or(|current| current != fingerprint)
    }

    pub fn record(&self, workspace_id: &str, fingerprint: &str) {
        self.fingerprints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(workspace_id.to_string(), fingerprint.to_string());
    }
}
