use super::*;

impl Client {
    pub fn events(&self, since: Option<u64>) -> Result<EventStream, ClientError> {
        EventStream::open(self, since)
    }

    pub fn sandbox(&self, name: impl Into<String>) -> Sandbox {
        Sandbox {
            client: self.clone(),
            name: name.into(),
        }
    }

    pub fn sandboxes(&self) -> Result<Value, ClientError> {
        self.get("/v1/sandboxes")
    }

    pub fn operations(&self) -> Operations {
        Operations {
            client: self.clone(),
        }
    }

    pub fn leases(&self) -> Leases {
        Leases {
            client: self.clone(),
        }
    }

    pub fn templates(&self) -> Templates {
        Templates {
            client: self.clone(),
        }
    }

    pub fn daemon_info(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon")
    }

    pub fn daemon_health(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon/health")
    }

    pub fn shutdown_project(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            self,
            enclave_protocol::http::Method::Post,
            "/v1/project/shutdown",
            Some(&body),
            key.as_deref(),
        )
    }
}
