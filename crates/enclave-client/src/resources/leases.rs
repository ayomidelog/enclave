use super::*;

/// TTL lease acquire, renew, release, and inspection.
pub struct Leases {
    pub(crate) client: Client,
}

impl Leases {
    /// List live leases.
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/leases")
    }

    /// Read one lease by id.
    pub fn get(&self, id: &str) -> Result<Value, ClientError> {
        self.client.get(&format!("/v1/leases/{}", segment(id)))
    }

    /// Acquire a lease from `spec` (target, holder, TTL, `on_release`).
    pub fn acquire(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            "/v1/leases",
            Some(&body),
            key.as_deref(),
        )
    }

    /// Extend a lease's TTL by `ttl_ms`.
    pub fn renew(&self, id: &str, ttl_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "ttl_ms": ttl_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("/v1/leases/{}/renew", segment(id)),
            Some(&body),
        )
    }

    /// Release a lease, applying its `on_release` policy.
    pub fn release(&self, id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("/v1/leases/{}", segment(id)),
            None,
        )
    }
}
