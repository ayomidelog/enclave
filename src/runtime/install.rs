use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;

use super::download::{self, ReleaseSource};
use super::manifest::{self, Manifest};
use super::paths::RuntimePaths;
use super::signature;

pub(crate) struct Installed {
    pub version: String,
    pub binary: PathBuf,
    pub current: bool,
}

pub(crate) fn install(
    paths: &RuntimePaths,
    source: ReleaseSource,
    force: bool,
) -> Result<Installed> {
    super::ensure_prefix(paths)?;
    let staging = paths
        .versions
        .join(format!(".staging-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    let result = install_into(paths, &staging, source, force);
    let _ = fs::remove_dir_all(&staging);
    result
}

fn install_into(
    paths: &RuntimePaths,
    staging: &Path,
    source: ReleaseSource,
    force: bool,
) -> Result<Installed> {
    let mut downloaded = None;
    let from_github = matches!(source, ReleaseSource::GitHub { .. });
    let (archive, expected, signature_path, version, source_label) = match source {
        ReleaseSource::Local { path, version } => {
            if !path.is_file() {
                bail!("runtime source {} is not a file", path.display());
            }
            let checksum = local_checksum(&path)?;
            let version = version
                .map(|version| download::normalize_version(&version))
                .unwrap_or_else(|| {
                    format!(
                        "local-{}",
                        &manifest::hash_file(&path).unwrap_or_default()[..12]
                    )
                });
            let signature = PathBuf::from(format!("{}.minisig", path.display()));
            (
                path,
                checksum,
                Some(signature),
                version,
                "local".to_string(),
            )
        }
        ReleaseSource::GitHub { version, channel } => {
            let version = match version {
                Some(version) => download::normalize_version(&version),
                None => download::latest_version(&channel)?,
            };
            let destination = staging.join("enclave.tar.gz");
            // A release download always fetches its signature: releases are
            // signed in CI, and one without a signature is refused below.
            let signature_destination = staging.join("enclave.tar.gz.minisig");
            let release = download::download_release(
                &version,
                &channel,
                &destination,
                Some(&signature_destination),
            )?;
            let expected = parse_checksum(&release.checksum)?;
            let label = release.source.clone();
            downloaded = Some(release.archive.clone());
            (
                release.archive,
                Some(expected),
                release.signature,
                version,
                label,
            )
        }
    };

    if let Some(expected) = expected.as_deref() {
        let actual = manifest::hash_file(&archive)?;
        if actual != expected {
            bail!("runtime archive hash {actual} does not match expected {expected}");
        }
    }
    if from_github {
        signature::verify_release(paths, &archive, signature_path.as_deref())?;
    } else {
        signature::verify_local_if_signed(paths, &archive, signature_path.as_deref())?;
    }

    let binary = staging.join("enclave");
    if is_tar_gzip(&archive)? {
        extract_binary(&archive, &binary)?;
        let netd = staging.join("enclave-netd");
        if extract_named(&archive, "enclave-netd", &netd)? {
            set_executable(&netd)?;
        }
    } else {
        fs::copy(&archive, &binary)
            .with_context(|| format!("failed to copy {}", archive.display()))?;
    }
    let hash = manifest::hash_file(&binary)?;

    let target = paths.version_dir(&version);
    if target.exists() && !force {
        bail!("enclave {version} is already installed; pass --force to replace it");
    }
    set_executable(&binary)?;
    fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&Manifest {
            version: version.clone(),
            sha256: hash,
            source: source_label,
            installed_at: chrono::Utc::now().to_rfc3339(),
        })?,
    )
    .context("failed to write runtime manifest")?;

    let had_current = manifest::current_version(paths).is_some();
    if target.exists() {
        let old = paths
            .versions
            .join(format!(".old-{}", uuid::Uuid::new_v4()));
        fs::rename(&target, &old)
            .with_context(|| format!("failed to move {}", target.display()))?;
        if let Err(error) = fs::rename(staging, &target) {
            let _ = fs::rename(&old, &target);
            return Err(error).with_context(|| format!("failed to install {}", target.display()));
        }
        let _ = fs::remove_dir_all(old);
    } else {
        fs::rename(staging, &target)
            .with_context(|| format!("failed to install {}", target.display()))?;
    }
    if let Some(downloaded) = downloaded {
        let _ = fs::remove_file(downloaded);
    }
    if !had_current {
        manifest::set_current(paths, &version)?;
    }
    Ok(Installed {
        version: version.clone(),
        binary: paths.version_binary(&version),
        current: !had_current,
    })
}

fn is_tar_gzip(path: &Path) -> Result<bool> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut magic = [0_u8; 2];
    let read = file.read(&mut magic)?;
    Ok(read == 2 && magic == [0x1f, 0x8b])
}

fn extract_binary(archive: &Path, destination: &Path) -> Result<()> {
    let file =
        File::open(archive).with_context(|| format!("failed to open {}", archive.display()))?;
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    for entry in tar.entries().context("failed to read runtime archive")? {
        let mut entry = entry.context("failed to read runtime archive entry")?;
        let path = entry
            .path()
            .context("invalid runtime archive path")?
            .into_owned();
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            bail!("runtime archive contains an unsafe path {}", path.display());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name != "enclave" && !name.starts_with("enclave-linux-") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            bail!(
                "runtime archive entry {} is not a regular file",
                path.display()
            );
        }
        copy_capped(&mut entry, destination, &path)?;
        return Ok(());
    }
    bail!("runtime archive does not contain the enclave binary")
}

/// Extract one named file from the archive. Returns whether it was found;
/// releases that predate network monitoring have no `enclave-netd`.
fn extract_named(archive: &Path, name: &str, destination: &Path) -> Result<bool> {
    let file =
        File::open(archive).with_context(|| format!("failed to open {}", archive.display()))?;
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    for entry in tar.entries().context("failed to read runtime archive")? {
        let mut entry = entry.context("failed to read runtime archive entry")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let entry_name = entry
            .path()
            .context("invalid runtime archive path")?
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        if entry_name != name {
            continue;
        }
        // Name it like the entry: a capped-copy error names the archive member.
        let path_buf = std::path::PathBuf::from(name);
        copy_capped(&mut entry, destination, &path_buf)?;
        return Ok(true);
    }
    Ok(false)
}

fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("failed to make {} executable", path.display()))
}

fn parse_checksum(raw: &str) -> Result<String> {
    let value = raw
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("downloaded checksum is not a SHA-256 digest");
    }
    Ok(value)
}

fn local_checksum(path: &Path) -> Result<Option<String>> {
    let sidecar = PathBuf::from(format!("{}.sha256", path.display()));
    let raw = match fs::read_to_string(&sidecar) {
        Ok(raw) => raw,
        // No sidecar: a local archive without a pinned hash installs on its
        // signature check alone, as before.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read checksum sidecar {}", sidecar.display()));
        }
    };
    // A sidecar that exists but does not parse must not silently disable the
    // hash check: corrupt it and any archive installs unchecked.
    parse_checksum(&raw)
        .map(Some)
        .with_context(|| format!("invalid checksum sidecar {}", sidecar.display()))
}

/// Cap for one extracted release binary (enclave / enclave-netd). Archives
/// themselves are size-capped at download; this bounds decompression bombs
/// whose tar headers declare small sizes but stream more.
const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

fn copy_capped(entry: &mut impl std::io::Read, destination: &Path, label: &Path) -> Result<()> {
    use std::io::Read as _;
    let mut output = File::create(destination)
        .with_context(|| format!("failed to create {}", destination.display()))?;
    let mut limited = entry.take(MAX_EXTRACTED_BYTES + 1);
    let copied = std::io::copy(&mut limited, &mut output)
        .with_context(|| format!("failed to extract {}", label.display()))?;
    if copied > MAX_EXTRACTED_BYTES {
        drop(output);
        let _ = fs::remove_file(destination);
        bail!(
            "runtime archive entry {} exceeds the {} MiB extraction cap",
            label.display(),
            MAX_EXTRACTED_BYTES / (1024 * 1024)
        );
    }
    output.flush()?;
    Ok(())
}
