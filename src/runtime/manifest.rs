use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::paths::RuntimePaths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub version: String,
    pub sha256: String,
    pub source: String,
    pub installed_at: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct VerifyReport {
    pub ok: bool,
    pub versions: Vec<VersionReport>,
}

#[derive(Debug, Serialize)]
pub(crate) struct VersionReport {
    pub version: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub(crate) fn installed_versions(paths: &RuntimePaths) -> Result<Vec<String>> {
    let entries = match fs::read_dir(&paths.versions) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read {}", paths.versions.display()))
        }
    };
    let mut versions = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            if let Some(name) = entry.file_name().to_str() {
                versions.push(name.to_string());
            }
        }
    }
    versions.sort_by_key(|left| version_key(left));
    Ok(versions)
}

pub(crate) fn current_version(paths: &RuntimePaths) -> Option<String> {
    fs::read_to_string(&paths.current)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn set_current(paths: &RuntimePaths, version: &str) -> Result<()> {
    if !paths.version_binary(version).is_file() {
        bail!(
            "enclave {version} is not installed under {}",
            paths.prefix.display()
        );
    }
    crate::fsutil::write_file_atomic(&paths.current, format!("{version}\n").as_bytes(), 0o644)
        .with_context(|| format!("failed to update {}", paths.current.display()))
}

pub(crate) fn remove(paths: &RuntimePaths, version: &str, force: bool) -> Result<()> {
    let directory = paths.version_dir(version);
    if !directory.is_dir() {
        bail!("enclave {version} is not installed");
    }
    if current_version(paths).as_deref() == Some(version) && !force {
        bail!("enclave {version} is current; pass --force or switch with `enclave runtime use`");
    }
    fs::remove_dir_all(&directory)
        .with_context(|| format!("failed to remove {}", directory.display()))?;
    if current_version(paths).as_deref() == Some(version) {
        let _ = fs::remove_file(&paths.current);
    }
    Ok(())
}

pub(crate) fn verify(paths: &RuntimePaths) -> Result<VerifyReport> {
    let mut versions = Vec::new();
    let mut ok = true;
    for version in installed_versions(paths)? {
        let binary = paths.version_binary(&version);
        let manifest_path = paths.manifest(&version);
        let failure = match fs::read(&manifest_path)
            .context("manifest is missing")
            .and_then(|raw| serde_json::from_slice::<Manifest>(&raw).context("manifest is invalid"))
        {
            Ok(manifest) => match hash_file(&binary) {
                Ok(hash) if hash == manifest.sha256 => None,
                Ok(_) => Some("binary hash does not match its manifest".to_string()),
                Err(error) => Some(format!("failed to read binary: {error}")),
            },
            Err(error) => Some(format!("{error:#}")),
        };
        if failure.is_some() {
            ok = false;
        }
        versions.push(VersionReport {
            version,
            ok: failure.is_none(),
            error: failure,
        });
    }
    Ok(VerifyReport { ok, versions })
}

pub(crate) fn hash_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(hash_bytes(&bytes))
}

pub(crate) fn hash_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}

fn version_key(version: &str) -> Vec<u64> {
    version
        .trim_start_matches('v')
        .split(['-', '.'])
        .map(|part| part.parse().unwrap_or(0))
        .collect()
}
