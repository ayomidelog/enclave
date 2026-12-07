use super::*;

pub struct Operations {
    pub(crate) client: Client,
}

impl Operations {
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/operations")
    }

    pub fn get(&self, id: &str) -> Result<Value, ClientError> {
        self.client.get(&format!("/v1/operations/{}", segment(id)))
    }

    pub fn wait(&self, id: &str, timeout_ms: u64) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "/v1/operations/{}/wait?timeout_ms={}",
            segment(id),
            timeout_ms
        ))
    }

    pub fn cancel(&self, id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("/v1/operations/{}/cancel", segment(id)),
            None,
        )
    }

    pub fn wait_for(
        &self,
        id: &str,
        timeout: std::time::Duration,
        mut on_progress: impl FnMut(&Value),
    ) -> Result<Value, ClientError> {
        let started = std::time::Instant::now();
        let mut seen = usize::MAX;
        loop {
            // The server-side wait only returns terminal states, which would
            // swallow progress callbacks, so this polls like the other SDKs.
            let operation = self.get(id)?;
            let phases = operation
                .get("phases")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if phases != seen {
                seen = phases;
                on_progress(&operation);
            }
            let state = operation.get("state").and_then(Value::as_str).unwrap_or("");
            if state != "queued" && state != "running" {
                return Ok(operation);
            }
            if started.elapsed() >= timeout {
                return Err(ClientError::Protocol(format!(
                    "operation {id} did not finish within {} ms",
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}
