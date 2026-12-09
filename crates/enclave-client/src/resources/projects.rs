use super::*;

/// Project usage snapshots and long-range history.
pub struct Projects {
    pub(crate) client: Client,
}

/// Options for a usage-history query.
#[derive(Debug, Clone, Default)]
pub struct UsageHistoryOptions {
    /// Range start (RFC 3339). Defaults to 24h before `to`.
    pub from: Option<String>,
    /// Range end (RFC 3339). Defaults to now.
    pub to: Option<String>,
    /// Bucket samples: raw, minute, hour, day. Defaults to hour.
    pub granularity: Option<String>,
}

impl Projects {
    /// Current usage snapshot for a project.
    pub fn usage(&self, name: &str) -> Result<Value, ClientError> {
        self.client
            .get(&format!("/v1/projects/{}/usage", segment(name)))
    }

    /// Bucketed usage history for a project over `[from, to)`.
    pub fn usage_history(
        &self,
        name: &str,
        options: &UsageHistoryOptions,
    ) -> Result<Value, ClientError> {
        let mut path = format!("/v1/projects/{}/usage/history", segment(name));
        let mut first = true;
        for (key, value) in [
            ("from", options.from.as_deref()),
            ("to", options.to.as_deref()),
            ("granularity", options.granularity.as_deref()),
        ] {
            if let Some(value) = value {
                path.push(if first { '?' } else { '&' });
                first = false;
                path.push_str(key);
                path.push('=');
                path.push_str(&segment(value));
            }
        }
        self.client.get(&path)
    }
}
