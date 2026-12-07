use super::*;

/// Workspace template build, lookup, instantiate, and removal.
pub struct Templates {
    pub(crate) client: Client,
}

impl Templates {
    /// List templates, optionally scoped.
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/templates")
    }

    /// Read one template version.
    pub fn get(&self, name: &str, version: &str) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "/v1/templates/{}/{}",
            segment(name),
            segment(version)
        ))
    }

    /// Build a template from `spec`.
    pub fn build(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            "/v1/templates",
            Some(&body),
            key.as_deref(),
        )
    }

    /// Create a workspace from a template version.
    pub fn instantiate(
        &self,
        name: &str,
        version: &str,
        target: &Value,
    ) -> Result<Value, ClientError> {
        let (body, key) = split_key(target);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!(
                "/v1/templates/{}/{}/instantiate",
                segment(name),
                segment(version)
            ),
            Some(&body),
            key.as_deref(),
        )
    }

    /// Remove a template version.
    pub fn remove(&self, name: &str, version: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("/v1/templates/{}/{}", segment(name), segment(version)),
            None,
        )
    }
}
