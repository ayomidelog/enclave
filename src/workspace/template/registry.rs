//! Template archives: export, import, and remote fetch.
//!
//! A registry archive is one tarball holding a template version:
//! `manifest.json`, `lockfile.json`, and the `fs/` plus `home-upper/`
//! snapshot trees. Import verifies the sealed digests before installing,
//! and refuses to overwrite an installed version whose digest differs,
//! which is what keeps a published name@version immutable. When the
//! trust store holds keys, the archive's sibling `.minisig` signature is
//! required and verified against each key in turn.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use sha2::Digest;

use super::{manifest_digest, scope_root, validate_component, TemplateManifest, TemplateScope};

const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(600);

pub fn export_template(
    state_dir: &Path,
    name: &str,
    version: &str,
    scope: Option<TemplateScope>,
    output: &Path,
) -> Result<TemplateManifest> {
    crate::operation::check_cancelled()?;
    let manifest = super::get(state_dir, name, version, scope)?;
    let root = scope_root(state_dir, TemplateScope::parse(&manifest.scope)?);
    let source = root.join(&manifest.name).join(&manifest.version);
    let staging = temporary_dir("template-export");
    let payload = staging.join(format!("{}-{}", manifest.name, manifest.version));
    std::fs::create_dir_all(&payload)
        .with_context(|| format!("failed to create {}", payload.display()))?;
    let outcome = (|| {
        crate::workspace::snapshot::copy_dir_recursive(&source, &payload, None)?;
        write_archive(&payload, output)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    outcome?;
    Ok(manifest)
}

pub fn import_template(
    state_dir: &Path,
    archive: &Path,
    scope: TemplateScope,
) -> Result<TemplateManifest> {
    crate::operation::check_cancelled()?;
    if !archive.is_file() {
        bail!(
            "archive {} does not exist or is not a regular file",
            archive.display()
        );
    }
    import_archive(state_dir, archive, scope)
}

pub enum FetchSource<'a> {
    Url(&'a str),
    Git {
        url: &'a str,
        rev: Option<&'a str>,
        path: Option<&'a str>,
    },
}

pub fn fetch_template(
    state_dir: &Path,
    source: FetchSource<'_>,
    digest_pin: Option<&str>,
    scope: TemplateScope,
) -> Result<TemplateManifest> {
    crate::operation::check_cancelled()?;
    let staging = temporary_dir("template-fetch");
    std::fs::create_dir_all(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    let outcome = (|| {
        let archive = match source {
            FetchSource::Url(url) => download_url(url, &staging)?,
            FetchSource::Git { url, rev, path } => clone_git(url, rev, path, &staging)?,
        };
        if let Some(pin) = digest_pin {
            verify_digest_pin(&archive, pin)?;
        }
        import_archive(state_dir, &archive, scope)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    outcome
}

fn import_archive(
    state_dir: &Path,
    archive: &Path,
    scope: TemplateScope,
) -> Result<TemplateManifest> {
    verify_signature_if_configured(state_dir, archive)?;
    let staging = temporary_dir("template-import");
    std::fs::create_dir_all(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    let outcome = (|| {
        extract_archive(archive, &staging)?;
        let extracted = locate_extracted_template(&staging)?;
        let mut manifest = read_template_manifest(&extracted)?;
        verify_template_digests(&extracted, &mut manifest)?;
        install_imported(state_dir, &extracted, &mut manifest, scope)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    outcome
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/template_registry.rs"]
mod tests;

fn trust_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("template-trust")
}

fn verify_signature_if_configured(state_dir: &Path, archive: &Path) -> Result<()> {
    let mut keys = Vec::new();
    if let Ok(entries) = std::fs::read_dir(trust_dir(state_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(OsStr::to_str) == Some("pub") {
                keys.push(path);
            }
        }
    }
    if keys.is_empty() {
        return Ok(());
    }
    let signature_path =
        archive.with_extension(format!("{}.minisig", destination_extension(archive)));
    if !signature_path.is_file() {
        bail!(
            "template archive signature is required because {} holds trust keys",
            trust_dir(state_dir).display()
        );
    }
    let bytes =
        std::fs::read(archive).with_context(|| format!("failed to read {}", archive.display()))?;
    let signature = minisign_verify::Signature::from_file(&signature_path)
        .map_err(|error| anyhow::anyhow!("invalid template signature: {error}"))?;
    for key_path in &keys {
        let key = minisign_verify::PublicKey::from_file(key_path)
            .with_context(|| format!("invalid trust key {}", key_path.display()))?;
        if key.verify(&bytes, &signature, false).is_ok() {
            return Ok(());
        }
    }
    bail!("template archive signature matches no trust key");
}

fn read_template_manifest(extracted: &Path) -> Result<TemplateManifest> {
    let path = extracted.join("manifest.json");
    let raw = std::fs::read(&path)
        .with_context(|| format!("archive has no manifest at {}", path.display()))?;
    let manifest: TemplateManifest =
        serde_json::from_slice(&raw).context("archive manifest is not valid template metadata")?;
    validate_component(&manifest.name, "template name")?;
    validate_component(&manifest.version, "template version")?;
    Ok(manifest)
}

fn verify_template_digests(extracted: &Path, manifest: &mut TemplateManifest) -> Result<()> {
    let actual_tree = crate::workspace::snapshot::digest_tree(&[
        ("fs", &extracted.join("fs")),
        ("home-upper", &extracted.join("home-upper")),
    ])
    .context("archive does not hold a snapshot tree")?;
    if manifest.snapshot_digest.is_empty() {
        manifest.snapshot_digest = actual_tree;
    } else if manifest.snapshot_digest != actual_tree {
        bail!("archive snapshot tree does not match its recorded digest");
    }
    let actual = manifest_digest(manifest);
    if manifest.digest.is_empty() {
        manifest.digest = actual;
    } else if manifest.digest != actual {
        bail!("archive manifest does not match its recorded digest");
    }
    Ok(())
}

fn install_imported(
    state_dir: &Path,
    extracted: &Path,
    manifest: &mut TemplateManifest,
    scope: TemplateScope,
) -> Result<TemplateManifest> {
    let root = scope_root(state_dir, scope);
    std::fs::create_dir_all(root.join(&manifest.name))
        .with_context(|| format!("failed to create {}", root.display()))?;
    let destination = crate::fsutil::ensure_path_within(
        &root,
        &root.join(&manifest.name).join(&manifest.version),
        "template directory",
    )?;
    if destination.is_dir() {
        let installed = super::get(state_dir, &manifest.name, &manifest.version, Some(scope))?;
        if installed.digest == manifest.digest && !manifest.digest.is_empty() {
            return Ok(installed);
        }
        bail!(
            "template {}@{} already exists with a different digest; remove it first",
            manifest.name,
            manifest.version
        );
    }
    std::fs::create_dir_all(destination.parent().expect("template parent"))
        .with_context(|| format!("failed to create {}", destination.display()))?;
    let staging = destination.with_file_name(format!(
        ".{}-{}-{}.staging",
        manifest.name,
        manifest.version,
        short_id()
    ));
    let _ = std::fs::remove_dir_all(&staging);
    crate::workspace::snapshot::copy_dir_recursive(extracted, &staging, None)?;
    crate::workspace::snapshot::seal_snapshot_payloads(&staging)?;
    crate::operation::check_cancelled()?;
    std::fs::rename(&staging, &destination)
        .with_context(|| format!("failed to install {}", destination.display()))?;
    manifest.scope = scope.as_str().to_string();
    crate::fsutil::write_file_atomic(
        &destination.join("manifest.json"),
        &serde_json::to_vec_pretty(&manifest)?,
        0o600,
    )?;
    Ok(manifest.clone())
}

fn write_archive(payload: &Path, output: &Path) -> Result<()> {
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let temporary = output.with_file_name(format!(
        ".{}.{}.tmp",
        output
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default(),
        short_id()
    ));
    let parent = payload
        .parent()
        .ok_or_else(|| anyhow::anyhow!("template payload {} has no parent", payload.display()))?;
    let name = payload
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("template payload has no name"))?;
    let mut command = crate::hostcmd::HostCommand::new("tar")
        .arg("-C")
        .arg(parent);
    if output_uses_gzip(output) {
        command = command.arg("-czf");
    } else {
        command = command.arg("-cf");
    }
    command
        .arg(&temporary)
        .arg(name)
        .timeout(ARCHIVE_TIMEOUT)
        .run_checked_cancellable()
        .with_context(|| format!("failed to run tar for {}", payload.display()))?;
    std::fs::rename(&temporary, output)
        .with_context(|| format!("failed to install {}", output.display()))?;
    Ok(())
}

fn extract_archive(archive: &Path, target_dir: &Path) -> Result<()> {
    crate::hostcmd::HostCommand::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(target_dir)
        .timeout(ARCHIVE_TIMEOUT)
        .run_checked()
        .with_context(|| format!("failed to run tar -xf {}", archive.display()))?;
    Ok(())
}

fn locate_extracted_template(extract_dir: &Path) -> Result<PathBuf> {
    if extract_dir.join("manifest.json").is_file() {
        return Ok(extract_dir.to_path_buf());
    }
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir(extract_dir)
        .with_context(|| format!("failed to read {}", extract_dir.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("manifest.json").is_file() {
            candidates.push(entry.path());
        }
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => bail!(
            "archive did not contain a template manifest under {}",
            extract_dir.display()
        ),
        _ => bail!(
            "archive contained multiple template payloads under {}; keep one template per archive",
            extract_dir.display()
        ),
    }
}

fn output_uses_gzip(path: &Path) -> bool {
    matches!(path.extension().and_then(OsStr::to_str), Some("gz" | "tgz"))
}

fn download_url(url: &str, staging: &Path) -> Result<PathBuf> {
    if !(url.starts_with("https://") || url.starts_with("file://")) {
        bail!("template fetch supports https:// and file:// URLs, not '{url}'");
    }
    let file_name = url
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .unwrap_or("template.tar.gz");
    let destination = staging.join(file_name);
    // --proto-redir pins redirect targets to the same schemes as the initial
    // URL: without it an https URL can redirect-downgrade to plain http (or
    // to file://) and the archive arrives unauthenticated.
    let output = crate::hostcmd::HostCommand::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https,file",
            "--proto-redir",
            "=https,file",
            "--retry",
            "3",
            "--max-time",
            "600",
            "-o",
        ])
        .arg(&destination)
        .arg(url)
        .timeout(ARCHIVE_TIMEOUT)
        .run()
        .with_context(|| format!("failed to run curl for {url}"))?;
    if !output.success() {
        bail!("download failed for {url}: {}", output.stderr_text().trim());
    }
    let signature_destination =
        destination.with_extension(format!("{}.minisig", destination_extension(&destination)));
    let _ = crate::hostcmd::HostCommand::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https,file",
            "--proto-redir",
            "=https,file",
            "--retry",
            "0",
            "--max-time",
            "60",
            "-o",
        ])
        .arg(&signature_destination)
        .arg(format!("{url}.minisig"))
        .timeout(Duration::from_secs(120))
        .run();
    Ok(destination)
}

fn destination_extension(destination: &Path) -> String {
    destination
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or("tar")
        .to_string()
}

/// Admit only transports that cannot execute a command: https, ssh, git,
/// file, and scp-like `user@host:path`. Everything else (`ext::`, `fd::`,
/// local paths starting with `-`) is refused before git sees it, because
/// git's own transport handling would happily run an ext:: command line as
/// the daemon user.
fn validate_git_url(url: &str) -> Result<()> {
    let has_control = url.chars().any(|ch| ch.is_whitespace() || ch.is_control());
    let scp_like = url
        .split_once(':')
        .is_some_and(|(host, _)| host.contains('@') && !host.contains('/'));
    let admitted = !has_control
        && (url.starts_with("https://")
            || url.starts_with("ssh://")
            || url.starts_with("git://")
            || url.starts_with("file://")
            || scp_like);
    if !admitted {
        bail!("template git fetch supports https, ssh, git, file, and scp-like URLs, not '{url}'");
    }
    Ok(())
}

fn validate_git_rev(rev: &str) -> Result<()> {
    if rev.is_empty()
        || rev.starts_with('-')
        || rev.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        bail!("invalid git revision '{rev}'");
    }
    Ok(())
}

fn clone_git(url: &str, rev: Option<&str>, path: Option<&str>, staging: &Path) -> Result<PathBuf> {
    validate_git_url(url)?;
    if let Some(rev) = rev {
        validate_git_rev(rev)?;
    }
    let checkout = staging.join("repo");
    let mut command = crate::hostcmd::HostCommand::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["clone", "--depth", "1"]);
    if let Some(rev) = rev {
        command = command.args(["--branch", rev]);
    }
    command = command.arg(url).arg(&checkout);
    // Bounded by the host-command deadline (with the archive timeout as the
    // budget): a hung remote must not wedge the daemon request forever, and
    // credential prompts are disabled outright via the env above.
    let output = command
        .timeout(ARCHIVE_TIMEOUT)
        .run()
        .with_context(|| format!("failed to run git clone for {url}"))?;
    if !output.success() {
        bail!(
            "git clone failed for {url}: {}",
            output.stderr_text().trim()
        );
    }
    if let Some(path) = path {
        let archive =
            crate::fsutil::ensure_path_within(&checkout, &checkout.join(path), "archive")?;
        if !archive.is_file() {
            bail!("cloned repo has no archive at '{path}'");
        }
        return Ok(archive);
    }
    let mut archives = Vec::new();
    collect_archives(&checkout, &mut archives)?;
    match archives.len() {
        1 => Ok(archives.remove(0)),
        0 => bail!("cloned repo holds no template archive"),
        _ => bail!("cloned repo holds several archives; pass --path to select one"),
    }
}

fn collect_archives(dir: &Path, archives: &mut Vec<PathBuf>) -> Result<()> {
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path
            .components()
            .any(|component| component.as_os_str() == ".git")
        {
            continue;
        }
        if path.is_dir() {
            collect_archives(&path, archives)?;
        } else if path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.ends_with(".tar.gz") || name.ends_with(".tar"))
        {
            archives.push(path);
        }
    }
    Ok(())
}

fn verify_digest_pin(archive: &Path, pin: &str) -> Result<()> {
    let expected = pin
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow::anyhow!("digest pin must use sha256:<hex>"))?;
    if expected.len() != 64 || !expected.chars().all(|char| char.is_ascii_hexdigit()) {
        bail!("digest pin must use sha256:<hex>");
    }
    let bytes =
        std::fs::read(archive).with_context(|| format!("failed to read {}", archive.display()))?;
    let mut digest = sha2::Sha256::new();
    digest.update(&bytes);
    let actual = format!("{:x}", digest.finalize());
    if actual != expected.to_ascii_lowercase() {
        bail!("downloaded archive does not match its digest pin");
    }
    Ok(())
}

/// Create a fresh staging directory under the system temp dir.
///
/// The name carries a random suffix and is created with `create_dir` (which
/// fails rather than following a pre-planted symlink), retrying on collision:
/// under a predictable name an attacker could pre-place a symlink and steer
/// the extraction — which runs as the daemon user — wherever it points.
fn temporary_dir(label: &str) -> PathBuf {
    for _ in 0..16 {
        let candidate = std::env::temp_dir().join(format!(
            "enclave-{label}-{}-{}",
            std::process::id(),
            short_id()
        ));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => continue,
        }
    }
    // Unreachable in practice; callers create_dir_all the result and fail
    // there if the temp dir itself is unusable.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "enclave-{label}-{}-{nanos}-{}",
        std::process::id(),
        short_id()
    ))
}

fn short_id() -> String {
    uuid::Uuid::new_v4().to_string()[..8].to_string()
}
