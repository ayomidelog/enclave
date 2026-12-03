use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde_json::Value;

const RELEASE_BASE: &str = "https://github.com/ayomidelog/enclave/releases";

pub(crate) fn archive_name() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("enclave-linux-x86_64.tar.gz"),
        "aarch64" => Ok("enclave-linux-aarch64.tar.gz"),
        arch => bail!("no prebuilt runtime for architecture '{arch}'"),
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ReleaseSource {
    Local {
        path: PathBuf,
        version: Option<String>,
    },
    GitHub {
        version: Option<String>,
        channel: String,
    },
}

pub(crate) struct Downloaded {
    pub archive: PathBuf,
    pub checksum: String,
    pub signature: Option<PathBuf>,
    pub source: String,
}

pub(crate) fn latest_version(channel: &str) -> Result<String> {
    let url = if channel == "stable" {
        "https://api.github.com/repos/ayomidelog/enclave/releases/latest".to_string()
    } else {
        "https://api.github.com/repos/ayomidelog/enclave/releases?per_page=10".to_string()
    };
    let output = curl_stdout(&url)?;
    let value: Value =
        serde_json::from_slice(&output).context("invalid GitHub release response")?;
    let tag = if channel == "stable" {
        value.get("tag_name").and_then(Value::as_str)
    } else {
        value
            .as_array()
            .and_then(|releases| releases.first())
            .and_then(|release| release.get("tag_name"))
            .and_then(Value::as_str)
    }
    .ok_or_else(|| anyhow::anyhow!("no release found for channel {channel}"))?;
    Ok(normalize_version(tag))
}

pub(crate) fn download_release(
    version: &str,
    channel: &str,
    destination: &Path,
    signature_destination: Option<&Path>,
) -> Result<Downloaded> {
    let version = normalize_version(version);
    let url = format!("{RELEASE_BASE}/download/v{version}/{}", archive_name()?);
    let checksum_url = format!("{url}.sha256");
    let checksum = String::from_utf8(curl_stdout(&checksum_url)?)
        .context("checksum response is not UTF-8")?
        .trim()
        .to_string();
    if !checksum.contains(&version) {
        // The release asset names the version in its checksum line. A mismatch here
        // would mean the tag and the asset describe different builds.
        bail!("release checksum for {version} names a different version");
    }
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    curl_to_file(&url, destination)?;
    if let Some(signature_destination) = signature_destination {
        curl_to_file(&format!("{url}.minisig"), signature_destination)?;
    }
    Ok(Downloaded {
        archive: destination.to_path_buf(),
        checksum,
        signature: signature_destination.map(Path::to_path_buf),
        source: format!("github:{channel}:{version}"),
    })
}

fn curl_stdout(url: &str) -> Result<Vec<u8>> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--retry",
            "3",
            "--max-time",
            "120",
            url,
        ])
        .output()
        .with_context(|| format!("failed to run curl for {url}"))?;
    if !output.status.success() {
        bail!(
            "download failed for {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn curl_to_file(url: &str, destination: &Path) -> Result<()> {
    let output = Command::new("curl")
        .args([
            "-fL",
            "--proto",
            "=https",
            "--retry",
            "3",
            "--max-time",
            "1800",
            "-o",
        ])
        .arg(destination)
        .arg(url)
        .output()
        .with_context(|| format!("failed to run curl for {url}"))?;
    if !output.status.success() {
        bail!(
            "download failed for {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

pub(crate) fn normalize_version(version: &str) -> String {
    version.trim().trim_start_matches('v').to_string()
}
