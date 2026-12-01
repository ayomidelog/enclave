//! Per-command secret files inside the workspace namespace.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::ExecSecret;

const SECRET_ROOT: &str = "/run/enclave/exec";

pub(super) struct SecretDirectory {
    path: PathBuf,
}

impl SecretDirectory {
    pub(super) fn create(secrets: &[ExecSecret]) -> Result<Option<Self>> {
        if secrets.is_empty() {
            return Ok(None);
        }
        let root = Path::new(SECRET_ROOT);
        fs::create_dir_all(root).with_context(|| format!("failed to create {}", root.display()))?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to secure {}", root.display()))?;

        let path = root.join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&path).with_context(|| format!("failed to create {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to secure {}", path.display()))?;

        let result = secrets.iter().try_for_each(|secret| {
            crate::auth::validate_env_token_name(&secret.name)?;
            let file = path.join(&secret.name);
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o400);
            let mut handle = options
                .open(&file)
                .with_context(|| format!("failed to create {}", file.display()))?;
            handle
                .write_all(secret.value.as_bytes())
                .with_context(|| format!("failed to write {}", file.display()))
        });
        if let Err(error) = result {
            let _ = fs::remove_dir_all(&path);
            return Err(error);
        }
        Ok(Some(Self { path }))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SecretDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
