use super::*;

impl Client {
    /// Read one workspace file through the daemon.
    pub fn read_file(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/files?path={}",
            encode(sandbox),
            encode(workspace),
            encode(path)
        );
        let response = self.send(
            Method::Get,
            &target,
            &[],
            "application/octet-stream",
            None,
            None,
        )?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(api_error(response))
        }
    }

    /// Write one workspace file, creating parents as needed.
    pub fn write_file(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
        bytes: &[u8],
        overwrite: bool,
    ) -> Result<Value, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/files?path={}&overwrite={}",
            encode(sandbox),
            encode(workspace),
            encode(path),
            overwrite
        );
        self.send(
            Method::Put,
            &target,
            bytes,
            "application/octet-stream",
            None,
            None,
        )
        .and_then(envelope_data)
    }

    /// List a workspace directory, optionally recursive.
    pub fn list_files(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Value, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/ls?path={}&recursive={}",
            encode(sandbox),
            encode(workspace),
            encode(path),
            recursive
        );
        self.get(&target)
    }
}
