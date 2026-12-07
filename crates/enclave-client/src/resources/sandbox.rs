use super::*;

pub struct Sandbox {
    pub(crate) client: Client,
    pub(crate) name: String,
}

impl Sandbox {
    fn base(&self) -> String {
        format!("/v1/sandboxes/{}", segment(&self.name))
    }

    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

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

    pub fn delete(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            None,
        )
    }

    pub fn delete_waiting(&self, wait_for_leases_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "wait_for_leases_ms": wait_for_leases_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            Some(&body),
        )
    }

    pub fn start(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/start", self.base()),
            None,
        )
    }

    pub fn stop(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/stop", self.base()),
            None,
        )
    }

    pub fn pause(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/pause", self.base()),
            None,
        )
    }

    pub fn resume(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resume", self.base()),
            None,
        )
    }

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

    pub fn workspace(&self, name: impl Into<String>) -> Workspace {
        Workspace {
            client: self.client.clone(),
            sandbox: self.name.clone(),
            name: name.into(),
        }
    }

    pub fn workspaces(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/workspaces", self.base()))
    }

    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
    }
}
