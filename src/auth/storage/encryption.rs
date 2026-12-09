//! Envelope encryption for token files at rest.
//!
//! A token file alone must not be enough to recover the credential: each
//! token is sealed with a fresh random data-encryption key (DEK), and the
//! DEK is wrapped (sealed) with a key-encryption key (KEK) from the local
//! keyring. The KEK never lives inside the state directory — a backup or
//! disk image of `<state_dir>` alone yields ciphertext only.
//!
//! File format (`ENC1`):
//!
//! ```text
//! magic "ENC1" | policy version u8 | kek version u32 BE | wrap nonce (12) | wrapped DEK (48)
//!              | token nonce (12)   | ciphertext + tag
//! ```
//!
//! Both AEAD operations bind the token's namespace (owner) and name as
//! associated data, so a file copied to another namespace or renamed
//! fails to decrypt instead of resolving as someone else's credential.
//!
//! Keyring sources, first hit wins:
//!
//! 1. `ENCLAVE_AUTH_KEK` — keyring text inline (same line format as the
//!    file; a bare 64-hex key reads as version 1).
//! 2. `$CREDENTIALS_DIRECTORY/auth-kek` — systemd-creds.
//! 3. `ENCLAVE_AUTH_KEY_FILE` — explicit keyring file path.
//! 4. Default key file beside the state directory
//!    (`<parent>/<state-dir-name>-auth-kek`), generated on first use.
//!
//! Keyring file format: one `current <version>` line and one
//! `v<version> <64-hex-char key>` line per version. Rotation is adding a
//! version and moving `current`; tokens sealed under older versions keep
//! decrypting, and `auth rewrap` re-seals them under the current one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};

use super::super::scope::TokenScope;

const MAGIC: &[u8; 4] = b"ENC1";
const POLICY_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
const TAG_LEN: usize = 16;
const WRAPPED_DEK_LEN: usize = DEK_LEN + TAG_LEN;
const HEADER_LEN: usize = 4 + 1 + 4 + NONCE_LEN + WRAPPED_DEK_LEN + NONCE_LEN;

#[derive(Debug, Clone)]
pub(super) struct Keyring {
    current: u32,
    keys: BTreeMap<u32, [u8; DEK_LEN]>,
}

impl Keyring {
    fn current_key(&self) -> Result<&[u8; DEK_LEN]> {
        self.keys
            .get(&self.current)
            .ok_or_else(|| anyhow::anyhow!("keyring has no current key version {}", self.current))
    }

    fn key(&self, version: u32) -> Result<&[u8; DEK_LEN]> {
        self.keys.get(&version).ok_or_else(|| {
            anyhow::anyhow!(
                "token was sealed with key version {version}, which this keyring does not have; \
                 restore that key version or re-seal the token"
            )
        })
    }
}

fn parse_keyring(text: &str, source: &str) -> Result<Keyring> {
    let trimmed = text.trim();
    // Bare hex convenience: a lone 64-char key is version 1, current.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut key = [0u8; DEK_LEN];
        decode_hex(trimmed, &mut key).with_context(|| format!("{source} is not valid hex"))?;
        return Ok(Keyring {
            current: 1,
            keys: BTreeMap::from([(1, key)]),
        });
    }
    let mut current = 1u32;
    let mut keys = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("current ") {
            current = rest
                .trim()
                .parse()
                .with_context(|| format!("{source}: invalid current version"))?;
            continue;
        }
        let Some(rest) = line.strip_prefix('v') else {
            bail!("{source}: unrecognized keyring line (expected 'current <n>' or 'v<n> <hex>')");
        };
        let (version, hex) = rest
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("{source}: key line is missing its key"))?;
        let version: u32 = version
            .trim()
            .parse()
            .with_context(|| format!("{source}: invalid key version"))?;
        let hex = hex.trim();
        if hex.len() != DEK_LEN * 2 {
            bail!("{source}: key version {version} is not 32 bytes of hex");
        }
        let mut key = [0u8; DEK_LEN];
        decode_hex(hex, &mut key)
            .with_context(|| format!("{source}: key version {version} is not valid hex"))?;
        keys.insert(version, key);
    }
    if keys.is_empty() {
        bail!("{source}: keyring contains no keys");
    }
    if !keys.contains_key(&current) {
        bail!("{source}: current version {current} has no key");
    }
    Ok(Keyring { current, keys })
}

fn decode_hex(text: &str, out: &mut [u8]) -> Result<()> {
    if text.len() != out.len() * 2 {
        bail!("expected {} hex characters", out.len() * 2);
    }
    for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_val(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("invalid hex character"),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn default_key_file(state_dir: &Path) -> PathBuf {
    let name = state_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "enclave".to_string());
    match state_dir.parent() {
        Some(parent) => parent.join(format!("{name}-auth-kek")),
        None => PathBuf::from(format!("{name}-auth-kek")),
    }
}

fn load_keyring(state_dir: &Path) -> Result<Keyring> {
    if let Ok(text) = std::env::var("ENCLAVE_AUTH_KEK") {
        if !text.trim().is_empty() {
            return parse_keyring(&text, "ENCLAVE_AUTH_KEK");
        }
    }
    if let Ok(dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let path = Path::new(&dir).join("auth-kek");
        if path.is_file() {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            return parse_keyring(&text, "systemd credential auth-kek");
        }
    }
    let explicit = std::env::var("ENCLAVE_AUTH_KEY_FILE")
        .ok()
        .filter(|v| !v.is_empty());
    let path = explicit
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| default_key_file(state_dir));
    if path.is_file() {
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        return parse_keyring(&text, &format!("key file {}", path.display()));
    }
    // First use: mint a version-1 keyring at the default location (or the
    // explicitly configured path). The file is outside the state dir, so
    // backups of the state dir alone still cannot recover tokens.
    let mut key = [0u8; DEK_LEN];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| anyhow::anyhow!("failed to generate auth key"))?;
    let text = format!("current 1\nv1 {}\n", encode_hex(&key));
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }
    crate::fsutil::write_file_atomic(&path, text.as_bytes(), 0o600)
        .with_context(|| format!("failed to write auth key file {}", path.display()))?;
    Ok(Keyring {
        current: 1,
        keys: BTreeMap::from([(1, key)]),
    })
}

fn token_aad(scope: &TokenScope, name: &str) -> Vec<u8> {
    format!(
        "enclave-auth:v{POLICY_VERSION}:{}:{name}",
        scope.user_id().unwrap_or("")
    )
    .into_bytes()
}

fn wrap_aad(scope: &TokenScope, name: &str) -> Vec<u8> {
    format!(
        "enclave-auth-wrap:v{POLICY_VERSION}:{}:{name}",
        scope.user_id().unwrap_or("")
    )
    .into_bytes()
}

fn sealed_key(key: &[u8; DEK_LEN]) -> LessSafeKey {
    LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key)
            .expect("32-byte key is valid for ChaCha20-Poly1305"),
    )
}

fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("failed to generate random bytes"))?;
    Ok(buf)
}

/// Seal `plaintext` for `(scope, name)` under the keyring's current key.
pub(super) fn encrypt_token(
    state_dir: &Path,
    scope: &TokenScope,
    name: &str,
    plaintext: &str,
) -> Result<Vec<u8>> {
    let keyring = load_keyring(state_dir)?;
    let kek = keyring.current_key()?;
    let kek_ver = keyring.current;
    let dek = random_bytes(DEK_LEN)?;
    let wrap_nonce = random_bytes(NONCE_LEN)?;
    let mut wrapped = dek.clone();
    sealed_key(kek)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(wrap_nonce_array(&wrap_nonce)),
            Aad::from(&wrap_aad(scope, name)),
            &mut wrapped,
        )
        .map_err(|_| anyhow::anyhow!("failed to wrap token key"))?;
    let ct_nonce = random_bytes(NONCE_LEN)?;
    let mut ciphertext = plaintext.as_bytes().to_vec();
    sealed_key(&dek_array(&dek))
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(wrap_nonce_array(&ct_nonce)),
            Aad::from(&token_aad(scope, name)),
            &mut ciphertext,
        )
        .map_err(|_| anyhow::anyhow!("failed to seal token"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(POLICY_VERSION);
    out.extend_from_slice(&kek_ver.to_be_bytes());
    out.extend_from_slice(&wrap_nonce);
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&ct_nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn wrap_nonce_array(bytes: &[u8]) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[..NONCE_LEN]);
    nonce
}

fn dek_array(bytes: &[u8]) -> [u8; DEK_LEN] {
    let mut key = [0u8; DEK_LEN];
    key.copy_from_slice(&bytes[..DEK_LEN]);
    key
}

/// Whether `bytes` uses the ENC1 envelope (vs legacy plaintext).
pub(super) fn is_sealed(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN && &bytes[..4] == MAGIC
}

/// The KEK version a sealed token was wrapped under, when sealed.
pub(super) fn sealed_kek_version(bytes: &[u8]) -> Option<u32> {
    if !is_sealed(bytes) {
        return None;
    }
    Some(u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]))
}

/// Open a token file's bytes. Legacy plaintext (pre-encryption files)
/// reads back unchanged, minus the trailing newline the old format had.
pub(super) fn decrypt_token(
    state_dir: &Path,
    scope: &TokenScope,
    name: &str,
    bytes: &[u8],
) -> Result<String> {
    if !is_sealed(bytes) {
        let text = String::from_utf8_lossy(bytes).into_owned();
        return Ok(text.trim_end_matches('\n').to_string());
    }
    if bytes[4] != POLICY_VERSION {
        bail!(
            "token file uses unsupported auth encryption policy version {}",
            bytes[4]
        );
    }
    let kek_ver = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
    let keyring = load_keyring(state_dir)?;
    let kek = keyring.key(kek_ver)?;
    let wrap_nonce = &bytes[9..9 + NONCE_LEN];
    let wrapped = &bytes[9 + NONCE_LEN..9 + NONCE_LEN + WRAPPED_DEK_LEN];
    let ct_nonce_start = 9 + NONCE_LEN + WRAPPED_DEK_LEN;
    let ct_nonce = &bytes[ct_nonce_start..ct_nonce_start + NONCE_LEN];
    let ciphertext = &bytes[ct_nonce_start + NONCE_LEN..];
    let mut dek = wrapped.to_vec();
    sealed_key(kek)
        .open_in_place(
            Nonce::assume_unique_for_key(wrap_nonce_array(wrap_nonce)),
            Aad::from(&wrap_aad(scope, name)),
            &mut dek,
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "failed to decrypt token key for '{name}': wrong key, wrong namespace/name, \
                 or the file was moved or tampered with"
            )
        })?;
    let mut plaintext = ciphertext.to_vec();
    // `open_in_place` returns the plaintext slice; the buffer still holds
    // the authentication tag past its end, so keep only the returned part.
    let opened = sealed_key(&dek_array(&dek))
        .open_in_place(
            Nonce::assume_unique_for_key(wrap_nonce_array(ct_nonce)),
            Aad::from(&token_aad(scope, name)),
            &mut plaintext,
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "failed to decrypt token '{name}': wrong key or the file was moved or tampered with"
            )
        })?;
    String::from_utf8(opened.to_vec()).context("decrypted token is not valid UTF-8")
}

/// Whether sealed `bytes` should be re-sealed under the current key:
/// legacy plaintext, or a non-current KEK version.
pub(super) fn needs_rewrap(state_dir: &Path, bytes: &[u8]) -> bool {
    match sealed_kek_version(bytes) {
        None => true,
        Some(version) => match load_keyring(state_dir) {
            Ok(keyring) => version != keyring.current,
            Err(_) => false,
        },
    }
}
