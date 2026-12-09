use super::*;

/// File reads, writes, and listings inside one workspace.
pub struct WorkspaceFiles {
    pub(crate) client: Client,
    pub(crate) sandbox: String,
    pub(crate) workspace: String,
}

impl WorkspaceFiles {
    /// Read `path` as bytes.
    pub fn read(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        self.client.read_file(&self.sandbox, &self.workspace, path)
    }

    /// Write `bytes` to `path`, overwriting unless told otherwise.
    pub fn write(&self, path: &str, bytes: &[u8], overwrite: bool) -> Result<Value, ClientError> {
        self.client
            .write_file(&self.sandbox, &self.workspace, path, bytes, overwrite)
    }

    /// List `path`, descending when `recursive`.
    pub fn list(&self, path: &str, recursive: bool) -> Result<Value, ClientError> {
        self.client
            .list_files(&self.sandbox, &self.workspace, path, recursive)
    }
}
