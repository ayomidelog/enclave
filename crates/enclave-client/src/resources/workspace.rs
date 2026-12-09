use super::*;

/// A handle for one workspace: lifecycle, exec, files, network, processes, jobs.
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

    /// Read the workspace record.
    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    /// Lifecycle status and runtime detail.
    pub fn status(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/status", self.base()))
    }

    /// CPU, memory, process, network, and I/O counters.
    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
    }

    /// Create the workspace from `spec` or converge it to match.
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

    /// Delete the workspace.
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

    /// Start a stopped workspace.
    pub fn start(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/start", self.base()),
            None,
        )
    }

    /// Stop a running workspace.
    pub fn stop(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/stop", self.base()),
            None,
        )
    }

    /// Freeze the workspace cgroup and withdraw its ports.
    pub fn pause(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/pause", self.base()),
            None,
        )
    }

    /// Thaw a paused workspace and restore its ports.
    pub fn resume(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resume", self.base()),
            None,
        )
    }

    /// Change limits; `allow_restart` permits a restart when the change needs one.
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

    /// Block until `condition` holds or `timeout_ms` passes.
    pub fn wait(&self, condition: &str, timeout_ms: u64) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/wait?condition={}&timeout_ms={}",
            self.base(),
            segment(condition),
            timeout_ms
        ))
    }

    /// Run `argv` buffered, with `options` for env, secrets, stdin, and cwd.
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

    /// Copy the workspace to `new_name`, optionally from a snapshot.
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

    /// Copy with full `CloneOptions` (snapshot, quiesce, partial, limits).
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

    /// Copy to every name in `names` with shared options.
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

    /// Read the workspace network policy.
    pub fn network(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network", self.base()))
    }

    /// Replace the workspace network policy live.
    pub fn set_network(&self, policy: &Value) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "network": policy });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Put,
            &format!("{}/network", self.base()),
            Some(&body),
        )
    }

    /// Aggregate network decision counts.
    pub fn network_summary(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network/summary", self.base()))
    }

    /// Decision log entries past `since_seq`, optionally filtered by verdict.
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

    /// List processes, as a tree when asked.
    pub fn processes(&self, tree: bool) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/processes{}",
            self.base(),
            if tree { "?tree=true" } else { "" }
        ))
    }

    /// Read one process by pid.
    pub fn process(&self, pid: u32) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/processes/{pid}", self.base()))
    }

    /// Deliver a whitelisted signal to one process.
    pub fn signal_process(&self, pid: u32, signal: &str) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "signal": signal });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/signal", self.base()),
            Some(&body),
        )
    }

    /// Kill one process.
    pub fn kill_process(&self, pid: u32) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/kill", self.base()),
            None,
        )
    }

    /// Kill every workspace process after a grace window.
    pub fn kill_all_processes(&self, grace_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "grace_ms": grace_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/kill-all", self.base()),
            Some(&body),
        )
    }

    /// List durable jobs.
    pub fn jobs(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/jobs", self.base()))
    }

    /// Cancel one job.
    pub fn cancel_job(&self, job_id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/jobs/{}/cancel", self.base(), segment(job_id)),
            None,
        )
    }

    /// A handle for this workspace's snapshots.
    pub fn snapshots(&self) -> Snapshots {
        Snapshots {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }

    /// A handle for this workspace's files.
    pub fn files(&self) -> WorkspaceFiles {
        WorkspaceFiles {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }
}
