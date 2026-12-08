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
    let archive = archive_name()?;
    let url = format!("{RELEASE_BASE}/download/v{version}/{archive}");
    let checksum_url = format!("{url}.sha256");
    let checksum = String::from_utf8(curl_stdout(&checksum_url)?)
        .context("checksum response is not UTF-8")?
        .trim()
        .to_string();
    // `sha256sum` lines name the file they digest. When the filename is
    // present it must be the archive being downloaded: a line for another
    // file would mean the tag and the asset describe different builds.
    if !checksum_names_archive(&checksum, archive) {
        bail!("release checksum does not name {archive}");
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

/// Hard cap on a release archive download. Real archives are tens of MiB;
/// 512 MiB leaves generous headroom while bounding what a compromised
/// endpoint can make the daemon write to disk.
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

fn curl_to_file(url: &str, destination: &Path) -> Result<()> {
    let output = Command::new("curl")
        .args([
            "-fL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
            &MAX_ARCHIVE_BYTES.to_string(),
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

/// Whether a checksum line belongs to an archive. A bare hash carries no name
/// and passes; a `sha256sum` line must name the archive being downloaded.
fn checksum_names_archive(checksum: &str, archive: &str) -> bool {
    let mut fields = checksum.split_whitespace();
    let (Some(_hash), name) = (fields.next(), fields.next()) else {
        return false;
    };
    name.is_none_or(|name| name == archive || name.ends_with(&format!("/{archive}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_lines_must_name_the_archive() {
        assert!(checksum_names_archive(
            "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508  enclave-linux-x86_64.tar.gz",
            "enclave-linux-x86_64.tar.gz"
        ));
        assert!(checksum_names_archive(
            "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508",
            "enclave-linux-x86_64.tar.gz"
        ));
        assert!(!checksum_names_archive(
            "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508  enclave-linux-aarch64.tar.gz",
            "enclave-linux-x86_64.tar.gz"
        ));
        assert!(!checksum_names_archive("", "enclave-linux-x86_64.tar.gz"));
    }
}
