use super::*;

/// A handle for one sandbox and its workspaces.
pub struct Sandbox {
    pub(crate) client: Client,
    pub(crate) name: String,
}

impl Sandbox {
    fn base(&self) -> String {
        format!("/v1/sandboxes/{}", segment(&self.name))
    }

    /// Read the sandbox record.
    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    /// Create the sandbox from `spec` or converge it to match.
    pub fn ensure(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Put,
            &self.base(),
            Some(&body),
            key.as_deref(),
        )
    }

    /// Delete the sandbox and its workspaces.
    pub fn delete(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            None,
        )
    }

    /// Delete, first waiting up to `wait_for_leases_ms` for lease holders.
    pub fn delete_waiting(&self, wait_for_leases_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "wait_for_leases_ms": wait_for_leases_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            Some(&body),
        )
    }

    /// Start a stopped sandbox.
    pub fn start(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/start", self.base()),
            None,
        )
    }

    /// Stop a running sandbox.
    pub fn stop(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/stop", self.base()),
            None,
        )
    }

    /// Freeze the sandbox cgroup in place.
    pub fn pause(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/pause", self.base()),
            None,
        )
    }

    /// Thaw a paused sandbox.
    pub fn resume(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resume", self.base()),
            None,
        )
    }

    /// Change sandbox limits from `limits`.
    pub fn resize(&self, limits: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(limits);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resize", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    /// A handle for one workspace in this sandbox.
    pub fn workspace(&self, name: impl Into<String>) -> Workspace {
        Workspace {
            client: self.client.clone(),
            sandbox: self.name.clone(),
            name: name.into(),
        }
    }

    /// List this sandbox's workspaces.
    pub fn workspaces(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/workspaces", self.base()))
    }

    /// Aggregate stats for this sandbox.
    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
    }

    /// List this sandbox's workspaces as discoverable services.
    pub fn services(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/services", self.base()))
    }

    /// List this sandbox's mesh links.
    pub fn mesh_links(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/mesh/links", self.base()))
    }

    /// Allow `from` to open `protocol` connections to `to` on `port`.
    pub fn mesh_add(
        &self,
        from: &str,
        to: &str,
        port: u16,
        protocol: &str,
    ) -> Result<Value, ClientError> {
        let body = serde_json::json!({
            "from": from,
            "to": to,
            "port": port,
            "protocol": protocol,
        });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/mesh/links", self.base()),
            Some(&body),
        )
    }

    /// Remove a mesh link.
    pub fn mesh_remove(
        &self,
        from: &str,
        to: &str,
        port: u16,
        protocol: &str,
    ) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!(
                "{}/mesh/links?from={}&to={}&port={}&protocol={}",
                self.base(),
                segment(from),
                segment(to),
                port,
                segment(protocol)
            ),
            None,
        )
    }
}
