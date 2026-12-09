//! Fetching plugin archives from a pinned HTTPS URL.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use super::plugins_root;

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

pub(super) struct RemoteSource {
    pub url: String,
    pub file_name: String,
    pub digest: Option<String>,
}

impl RemoteSource {
    /// Lowercased scheme: URL schemes are case-insensitive, and the raw
    /// spelling must not bypass the loopback-plaintext check below
    /// (`HTTP://...` is still plain HTTP).
    fn scheme(&self) -> String {
        self.url
            .split_once("://")
            .map(|(scheme, _)| scheme.to_ascii_lowercase())
            .unwrap_or_default()
    }

    fn is_loopback(&self) -> bool {
        let authority = self
            .url
            .split_once("://")
            .and_then(|(_, rest)| rest.split('/').next())
            .unwrap_or("");
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        matches!(host, "127.0.0.1" | "localhost" | "::1")
    }
}

/// Parse a remote source, or return `None` when it is a local path.
pub(super) fn parse(source: &str) -> Result<Option<RemoteSource>> {
    let lowered = source.to_ascii_lowercase();
    if !(lowered.starts_with("https://") || lowered.starts_with("http://")) {
        if lowered.contains("://") {
            bail!("plugin install URLs must use https (or http on the loopback interface)");
        }
        return Ok(None);
    }
    let (url, fragment) = match source.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (source, None),
    };
    let digest = match fragment {
        None => None,
        Some(fragment) => {
            let Some(value) = fragment.strip_prefix("sha256=") else {
                bail!("plugin URL fragments must use sha256=<64 hex characters>");
            };
            let value = value.to_ascii_lowercase();
            if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("plugin URL sha256 digest must be 64 hex characters");
            }
            Some(value)
        }
    };
    let rest = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("plugin URL must name an archive path"))?;
    if authority.is_empty() || authority.contains('@') {
        bail!("plugin URL must name a host without credentials");
    }
    let path = path.split('?').next().unwrap_or(path);
    let file_name = path
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| anyhow::anyhow!("plugin URL must name an archive file"))?;
    if !(file_name.ends_with(".tar")
        || file_name.ends_with(".tar.gz")
        || file_name.ends_with(".tgz"))
    {
        bail!("plugin URL must end with .tar, .tar.gz, or .tgz");
    }
    let source = RemoteSource {
        url: url.to_string(),
        file_name: file_name.to_string(),
        digest,
    };
    if source.scheme() == "http" && !source.is_loopback() {
        bail!("plain HTTP plugin installs are only allowed on the loopback interface");
    }
    Ok(Some(source))
}

/// Download an archive into the plugin staging area.
///
/// The returned staging directory is removed by the caller after installation.
pub(super) fn download(state_dir: &Path, source: &RemoteSource) -> Result<(PathBuf, PathBuf)> {
    let staging = plugins_root(state_dir)
        .join(".staging")
        .join(format!("download-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    let destination = staging.join(&source.file_name);
    let proto = if source.scheme() == "https" {
        "=https"
    } else {
        "=http"
    };
    let output = Command::new("curl")
        .args([
            "-fL",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            "--max-time",
            "300",
            "--max-filesize",
            &MAX_ARCHIVE_BYTES.to_string(),
            "--proto",
            proto,
            "--proto-redir",
            proto,
            "-o",
        ])
        .arg(&destination)
        .arg(&source.url)
        .output()
        .with_context(|| format!("failed to run curl for {}", source.url))?;
    if !output.status.success() {
        let _ = fs::remove_dir_all(&staging);
        bail!(
            "plugin download failed for {}: {}",
            source.url,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let metadata = match fs::metadata(&destination)
        .with_context(|| format!("failed to inspect {}", destination.display()))
    {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    if !metadata.is_file() || metadata.len() > MAX_ARCHIVE_BYTES {
        let _ = fs::remove_dir_all(&staging);
        bail!(
            "plugin archive from {} is not a regular file within the size limit",
            source.url
        );
    }
    if let Some(expected) = source.digest.as_deref() {
        let actual = match hash_file(&destination) {
            Ok(actual) => actual,
            Err(error) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(error);
            }
        };
        if actual != expected {
            let _ = fs::remove_dir_all(&staging);
            bail!("plugin archive SHA-256 {actual} does not match the pinned digest {expected}");
        }
    }
    Ok((destination, staging))
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}
