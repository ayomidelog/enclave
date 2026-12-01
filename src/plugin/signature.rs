use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use ring::signature;
use sha2::{Digest, Sha256};

use super::manifest::artifact_root;

const DOMAIN: &[u8] = b"enclave-plugin-artifact-v1\0";
const MAX_ARTIFACT_FILES: usize = 4096;
const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4096;
const SPKI_ED25519_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(crate) struct TrustStore {
    keys: Vec<[u8; 32]>,
}

impl TrustStore {
    pub(super) fn load(state_dir: &Path) -> Result<Option<Self>> {
        let roots = [
            state_dir.join("plugin-keys"),
            PathBuf::from("/etc/enclave/plugin-keys.d"),
        ];

        let mut configured = false;
        let mut keys = Vec::new();
        for root in roots {
            let entries = match fs::read_dir(&root) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("failed to read plugin key directory {}", root.display())
                    })
                }
            };
            configured = true;
            for entry in entries {
                let entry = entry.with_context(|| format!("failed to read {}", root.display()))?;
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                let path = entry.path();
                if path.extension().and_then(|value| value.to_str()) != Some("pub") {
                    continue;
                }
                let key = read_public_key(&path)?;
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }

        if !configured {
            return Ok(None);
        }
        Ok(Some(Self { keys }))
    }
}

pub(crate) fn verify(manifest_path: &Path, trust: &TrustStore, manifest: &[u8]) -> Result<()> {
    let root = artifact_root(manifest_path);
    let digest = artifact_digest(root)?;
    let current = read_artifact(manifest_path, MAX_MANIFEST_BYTES)?;
    if current != manifest {
        bail!(
            "plugin manifest {} changed while its signature was checked",
            manifest_path.display()
        );
    }
    let signature_path = root.join("plugin.sig");
    let encoded = read_artifact(&signature_path, MAX_SIGNATURE_BYTES).with_context(|| {
        format!(
            "plugin signature {} is missing or unreadable while signed plugins are required",
            signature_path.display()
        )
    })?;
    let encoded = std::str::from_utf8(&encoded)
        .with_context(|| format!("invalid plugin signature {}", signature_path.display()))?;
    let signature = decode_base64(encoded.trim())
        .with_context(|| format!("invalid plugin signature {}", signature_path.display()))?;
    let verified = trust.keys.iter().any(|key| {
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(&digest, &signature)
            .is_ok()
    });
    if !verified {
        bail!(
            "plugin signature {} does not match a trusted key",
            signature_path.display()
        );
    }
    Ok(())
}

pub fn artifact_digest(root: &Path) -> Result<[u8; 32]> {
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    collect_files(root, root, &mut files, &mut total_bytes)?;
    files.sort_by(|left, right| left.0.cmp(&right.0));

    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for (relative, path) in files {
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        let bytes = read_artifact(&path, metadata.len())
            .with_context(|| format!("failed to read plugin artifact {}", path.display()))?;
        let name = relative.to_string_lossy();
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update(metadata.len().to_be_bytes());
        hasher.update((metadata_mode(&metadata) & 0o777).to_be_bytes());
        hasher.update(&bytes);
    }
    Ok(hasher.finalize().into())
}

pub fn artifact_digest_hex(root: &Path) -> Result<String> {
    let digest = artifact_digest(root)?;
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    Ok(hex)
}

fn collect_files(
    root: &Path,
    directory: &Path,
    files: &mut Vec<(PathBuf, PathBuf)>,
    total_bytes: &mut u64,
) -> Result<()> {
    let entries = fs::read_dir(directory)
        .with_context(|| format!("failed to read plugin directory {}", directory.display()))?;
    for entry in entries {
        let entry = entry
            .with_context(|| format!("failed to read plugin directory {}", directory.display()))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            bail!(
                "plugin artifacts must not contain symlinks: {}",
                path.display()
            );
        }
        if metadata.is_dir() {
            collect_files(root, &path, files, total_bytes)?;
            continue;
        }
        if !metadata.is_file() {
            bail!(
                "plugin artifacts must contain only regular files and directories: {}",
                path.display()
            );
        }
        if path == root.join("plugin.sig") {
            continue;
        }
        if files.len() >= MAX_ARTIFACT_FILES {
            bail!("plugin artifact contains more than {MAX_ARTIFACT_FILES} files");
        }
        *total_bytes = total_bytes.saturating_add(metadata.len());
        if *total_bytes > MAX_ARTIFACT_BYTES {
            bail!("plugin artifact exceeds {MAX_ARTIFACT_BYTES} bytes");
        }
        let relative = path
            .strip_prefix(root)
            .expect("artifact file is below its root")
            .to_path_buf();
        files.push((relative, path));
    }
    Ok(())
}

pub(super) fn read_public_key(path: &Path) -> Result<[u8; 32]> {
    let raw = read_artifact(path, MAX_MANIFEST_BYTES)
        .with_context(|| format!("failed to read plugin public key {}", path.display()))?;
    let text = String::from_utf8(raw)
        .with_context(|| format!("plugin public key {} is not UTF-8", path.display()))?;
    let key = if text.contains("BEGIN PUBLIC KEY") {
        let body = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let der = decode_base64(body.trim())
            .with_context(|| format!("invalid PEM public key {}", path.display()))?;
        if der.len() != SPKI_ED25519_PREFIX.len() + 32 || !der.starts_with(SPKI_ED25519_PREFIX) {
            bail!(
                "plugin public key {} is not an Ed25519 SubjectPublicKeyInfo",
                path.display()
            );
        }
        der[SPKI_ED25519_PREFIX.len()..].to_vec()
    } else {
        decode_base64(text.trim())
            .with_context(|| format!("invalid public key {}", path.display()))?
    };
    key.try_into().map_err(|key: Vec<u8>| {
        anyhow!(
            "plugin public key {} must be 32 bytes, found {}",
            path.display(),
            key.len()
        )
    })
}

pub(super) fn key_fingerprint(key: &[u8; 32]) -> String {
    let digest = Sha256::digest(key);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

fn read_artifact(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if !metadata.is_file() {
        bail!("plugin artifact {} is not a regular file", path.display());
    }
    if metadata.len() > limit {
        bail!("plugin artifact {} exceeds {} bytes", path.display(), limit);
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if bytes.len() as u64 != metadata.len() {
        bail!(
            "plugin artifact {} changed while it was read",
            path.display()
        );
    }
    Ok(bytes)
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|error| anyhow!("invalid base64: {error}"))
}

#[cfg(unix)]
fn metadata_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    metadata.mode()
}

#[cfg(not(unix))]
fn metadata_mode(_metadata: &fs::Metadata) -> u32 {
    0
}
