use super::*;

pub struct WorkspaceFiles {
    pub(crate) client: Client,
    pub(crate) sandbox: String,
    pub(crate) workspace: String,
}

impl WorkspaceFiles {
    pub fn read(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        self.client.read_file(&self.sandbox, &self.workspace, path)
    }

    pub fn write(&self, path: &str, bytes: &[u8], overwrite: bool) -> Result<Value, ClientError> {
        self.client
            .write_file(&self.sandbox, &self.workspace, path, bytes, overwrite)
    }

    pub fn list(&self, path: &str, recursive: bool) -> Result<Value, ClientError> {
        self.client
            .list_files(&self.sandbox, &self.workspace, path, recursive)
    }
}
