use super::*;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Scratch {
    state_dir: PathBuf,
    key_file: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "enclave-auth-storage-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let key_file = root.join("auth-kek");
        std::env::set_var("ENCLAVE_AUTH_KEY_FILE", &key_file);
        std::env::remove_var("ENCLAVE_AUTH_KEK");
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        Self {
            state_dir,
            key_file,
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.state_dir.parent().expect("root"));
    }
}

fn shared() -> TokenScope {
    TokenScope::Shared
}

#[test]
fn stored_token_is_sealed_and_round_trips() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let scratch = Scratch::new("roundtrip");
    let outcome = store_token(
        &scratch.state_dir,
        &shared(),
        "github",
        "secret-value",
        false,
    )
    .expect("store");
    assert!(outcome.stored());
    let bytes = std::fs::read(outcome.path()).expect("read stored file");
    assert!(
        encryption::is_sealed(&bytes),
        "stored file must be ENC1-sealed"
    );
    assert!(
        !bytes
            .windows(b"secret-value".len())
            .any(|w| w == b"secret-value"),
        "plaintext must not appear in the stored file"
    );
    let loaded = load_token(&scratch.state_dir, &shared(), "github")
        .expect("load")
        .expect("token present");
    assert_eq!(loaded, "secret-value");
}

#[test]
fn moved_or_renamed_token_file_fails_to_decrypt() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let scratch = Scratch::new("moved");
    let alice = TokenScope::User("alice".to_string());
    let bob = TokenScope::User("bob".to_string());
    let outcome = store_token(&scratch.state_dir, &alice, "github", "alice-secret", false)
        .expect("store alice");
    // Copied into Bob's namespace: associated data binds owner, so this
    // must not resolve as Bob's credential.
    store_token(&scratch.state_dir, &bob, "github", "bob-secret", true).expect("store bob");
    let bob_path = token_path_for_name(
        &paths::token_dir_if_exists(&scratch.state_dir, &bob)
            .expect("bob dir lookup")
            .expect("bob dir"),
        "github",
    )
    .expect("bob path");
    std::fs::copy(outcome.path(), &bob_path).expect("copy file to bob");
    assert!(
        load_token(&scratch.state_dir, &bob, "github").is_err(),
        "Alice's file copied into Bob's namespace must not decrypt as Bob's"
    );

    // Renamed within the same namespace: name is bound too.
    let alice_dir = paths::token_dir_if_exists(&scratch.state_dir, &alice)
        .expect("alice dir lookup")
        .expect("alice dir");
    let renamed_path = token_path_for_name(&alice_dir, "npm").expect("renamed path");
    std::fs::copy(outcome.path(), &renamed_path).expect("copy to renamed file");
    assert!(
        load_token(&scratch.state_dir, &alice, "npm").is_err(),
        "a renamed token file must not decrypt under the new name"
    );
}

#[test]
fn tampered_token_file_fails_to_decrypt() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let scratch = Scratch::new("tamper");
    let outcome = store_token(
        &scratch.state_dir,
        &shared(),
        "github",
        "secret-value",
        false,
    )
    .expect("store");
    let mut bytes = std::fs::read(outcome.path()).expect("read stored file");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(outcome.path(), &bytes).expect("write tampered file");
    // Restore the mode write_file may have kept; tampering is about content.
    assert!(
        load_token(&scratch.state_dir, &shared(), "github").is_err(),
        "tampered ciphertext must not decrypt"
    );
}

#[test]
fn legacy_plaintext_token_upgrades_on_load() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let scratch = Scratch::new("legacy");
    let outcome = store_token(&scratch.state_dir, &shared(), "github", "placeholder", true)
        .expect("seed store");
    // Simulate a pre-encryption file at the same path.
    crate::fsutil::write_file_atomic(outcome.path(), b"legacy-secret\n", 0o600)
        .expect("write legacy plaintext");
    let loaded = load_token(&scratch.state_dir, &shared(), "github")
        .expect("load legacy")
        .expect("token present");
    assert_eq!(loaded, "legacy-secret");
    let bytes = std::fs::read(outcome.path()).expect("reread upgraded file");
    assert!(
        encryption::is_sealed(&bytes),
        "legacy plaintext must be upgraded to sealed form on load"
    );
}

#[test]
fn rotation_keeps_old_tokens_readable_and_rewrap_reseals() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let scratch = Scratch::new("rotate");
    let outcome =
        store_token(&scratch.state_dir, &shared(), "github", "rotate-me", false).expect("store v1");
    assert_eq!(
        encryption::sealed_kek_version(&std::fs::read(outcome.path()).expect("read v1 file")),
        Some(1)
    );

    // Rotate: append version 2 to the keyring and make it current.
    let key_text = std::fs::read_to_string(&scratch.key_file).expect("read keyring");
    let mut key2 = [0u8; 32];
    for (i, byte) in key2.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_add(7);
    }
    let v1_line = key_text
        .lines()
        .find(|line| line.starts_with("v1 "))
        .expect("v1 line");
    let mut v2_hex = String::with_capacity(key2.len() * 2);
    for byte in &key2 {
        v2_hex.push_str(&format!("{byte:02x}"));
    }
    let rotated = format!("current 2\n{v1_line}\nv2 {v2_hex}\n");
    crate::fsutil::write_file_atomic(&scratch.key_file, rotated.as_bytes(), 0o600)
        .expect("write rotated keyring");

    // Old token still loads under the rotated keyring.
    let loaded = load_token(&scratch.state_dir, &shared(), "github")
        .expect("load after rotation")
        .expect("token present");
    assert_eq!(loaded, "rotate-me");

    // Rewrap reseals to v2; a second pass is a no-op (resumable/idempotent).
    let first = rewrap_all_tokens(&scratch.state_dir).expect("rewrap");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].outcome, RewrapOutcome::Rewrapped);
    assert_eq!(
        encryption::sealed_kek_version(&std::fs::read(outcome.path()).expect("read v2 file")),
        Some(2)
    );
    let second = rewrap_all_tokens(&scratch.state_dir).expect("rewrap again");
    assert_eq!(second[0].outcome, RewrapOutcome::AlreadyCurrent);
    let loaded = load_token(&scratch.state_dir, &shared(), "github")
        .expect("load after rewrap")
        .expect("token present");
    assert_eq!(loaded, "rotate-me");
}
