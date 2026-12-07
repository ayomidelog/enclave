use super::*;

pub struct Workspace {
    pub(crate) client: Client,
    pub(crate) sandbox: String,
    pub(crate) name: String,
}

impl Workspace {
    fn base(&self) -> String {
        format!(
            "/v1/sandboxes/{}/workspaces/{}",
            segment(&self.sandbox),
            segment(&self.name)
        )
    }

    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    pub fn status(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/status", self.base()))
    }

    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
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

    pub fn resize(&self, limits: &Value, allow_restart: bool) -> Result<Value, ClientError> {
        let (body, key) = split_key(limits);
        let mut body = body;
        let object = body.as_object_mut().ok_or_else(|| {
            ClientError::Protocol("resize limits must be a JSON object".to_string())
        })?;
        object.insert("allow_restart".to_string(), Value::Bool(allow_restart));
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resize", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn wait(&self, condition: &str, timeout_ms: u64) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/wait?condition={}&timeout_ms={}",
            self.base(),
            segment(condition),
            timeout_ms
        ))
    }

    pub fn exec(&self, argv: &[String], options: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(options);
        let mut body = body;
        let object = body.as_object_mut().ok_or_else(|| {
            ClientError::Protocol("exec options must be a JSON object".to_string())
        })?;
        let argv = serde_json::to_value(argv)
            .map_err(|error| ClientError::Protocol(format!("invalid argv: {error}")))?;
        object.insert("argv".to_string(), argv);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/exec", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn clone_to(
        &self,
        new_name: &str,
        from_snapshot: Option<&str>,
    ) -> Result<Value, ClientError> {
        self.clone_with_options(
            new_name,
            &CloneOptions {
                from_snapshot: from_snapshot.map(str::to_string),
                ..CloneOptions::default()
            },
        )
    }

    pub fn clone_with_options(
        &self,
        new_name: &str,
        options: &CloneOptions,
    ) -> Result<Value, ClientError> {
        let mut body = serde_json::json!({ "as": new_name });
        options.apply(&mut body);
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/clone", self.base()),
            Some(&body),
        )
    }

    pub fn clone_many(
        &self,
        names: &[String],
        options: &CloneOptions,
    ) -> Result<Value, ClientError> {
        let mut body = serde_json::json!({ "names": names });
        options.apply(&mut body);
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/clone", self.base()),
            Some(&body),
        )
    }

    pub fn network(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network", self.base()))
    }

    pub fn set_network(&self, policy: &Value) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "network": policy });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Put,
            &format!("{}/network", self.base()),
            Some(&body),
        )
    }

    pub fn network_summary(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network/summary", self.base()))
    }

    pub fn network_log(
        &self,
        verdict: Option<&str>,
        since_seq: u64,
        limit: u64,
    ) -> Result<Value, ClientError> {
        let mut path = format!(
            "{}/network/log?since_seq={since_seq}&limit={limit}",
            self.base()
        );
        if let Some(verdict) = verdict {
            path.push_str(&format!("&verdict={verdict}"));
        }
        self.client.get(&path)
    }

    pub fn processes(&self, tree: bool) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/processes{}",
            self.base(),
            if tree { "?tree=true" } else { "" }
        ))
    }

    pub fn process(&self, pid: u32) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/processes/{pid}", self.base()))
    }

    pub fn signal_process(&self, pid: u32, signal: &str) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "signal": signal });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/signal", self.base()),
            Some(&body),
        )
    }

    pub fn kill_process(&self, pid: u32) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/kill", self.base()),
            None,
        )
    }

    pub fn kill_all_processes(&self, grace_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "grace_ms": grace_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/kill-all", self.base()),
            Some(&body),
        )
    }

    pub fn jobs(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/jobs", self.base()))
    }

    pub fn cancel_job(&self, job_id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/jobs/{}/cancel", self.base(), segment(job_id)),
            None,
        )
    }

    pub fn snapshots(&self) -> Snapshots {
        Snapshots {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }

    pub fn files(&self) -> WorkspaceFiles {
        WorkspaceFiles {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }
}
