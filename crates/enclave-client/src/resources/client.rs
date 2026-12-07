use super::*;

impl Client {
    /// Open the server-sent event stream, optionally resuming after `since`.
    pub fn events(&self, since: Option<u64>) -> Result<EventStream, ClientError> {
        EventStream::open(self, since)
    }

    /// A handle for the named sandbox.
    pub fn sandbox(&self, name: impl Into<String>) -> Sandbox {
        Sandbox {
            client: self.clone(),
            name: name.into(),
        }
    }

    /// List every sandbox on the daemon.
    pub fn sandboxes(&self) -> Result<Value, ClientError> {
        self.get("/v1/sandboxes")
    }

    /// A handle for lifecycle operations.
    pub fn operations(&self) -> Operations {
        Operations {
            client: self.clone(),
        }
    }

    /// A handle for TTL leases.
    pub fn leases(&self) -> Leases {
        Leases {
            client: self.clone(),
        }
    }

    /// A handle for project usage and history.
    pub fn projects(&self) -> Projects {
        Projects {
            client: self.clone(),
        }
    }

    /// A handle for workspace templates.
    pub fn templates(&self) -> Templates {
        Templates {
            client: self.clone(),
        }
    }

    /// Daemon version, protocol range, and capabilities.
    pub fn daemon_info(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon")
    }

    /// Daemon health checks and active-operation detail.
    pub fn daemon_health(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon/health")
    }

    /// Shut a project down to the requested scope.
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
