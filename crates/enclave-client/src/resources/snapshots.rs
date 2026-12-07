use super::*;

pub struct Snapshots {
    pub(crate) client: Client,
    pub(crate) sandbox: String,
    pub(crate) workspace: String,
}

impl Snapshots {
    fn base(&self) -> String {
        format!(
            "/v1/sandboxes/{}/workspaces/{}/snapshots",
            segment(&self.sandbox),
            segment(&self.workspace)
        )
    }

    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    pub fn create(&self, name: Option<&str>) -> Result<Value, ClientError> {
        let body = match name {
            Some(name) => serde_json::json!({ "name": name }),
            None => serde_json::json!({}),
        };
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &self.base(),
            Some(&body),
        )
    }

    pub fn restore(&self, name: &str) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "snapshot": name });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/{}/restore", self.base(), segment(name)),
            Some(&body),
        )
    }

    pub fn delete(&self, name: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("{}/{}", self.base(), segment(name)),
            None,
        )
    }

    pub fn verify(&self, name: &str) -> Result<Value, ClientError> {
        self.client
            .get(&format!("{}/{}/verify", self.base(), segment(name)))
    }

    pub fn diff(&self, before: &str, after: &str) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/diff?a={}&b={}",
            self.base(),
            segment(before),
            segment(after)
        ))
    }

    pub fn download_archive(
        &self,
        name: &str,
        offset: u64,
    ) -> Result<crate::stream::FrameStream, ClientError> {
        self.client
            .stream_snapshot_archive(&self.sandbox, &self.workspace, name, offset)
    }

    pub fn upload_chunk(
        &self,
        session: &str,
        offset: u64,
        final_chunk: bool,
        chunk: &[u8],
        name: Option<&str>,
        replace: bool,
    ) -> Result<Value, ClientError> {
        self.client.upload_snapshot_chunk(
            &crate::stream::SnapshotUploadTarget {
                sandbox: &self.sandbox,
                workspace: &self.workspace,
                session,
                offset,
                final_chunk,
                name,
                replace,
            },
            chunk,
        )
    }
}
