use super::*;

fn inputs<'a>(
    bases: &'a [String],
    setup: &'a [String],
    env: &'a [(String, String)],
) -> SetupInputs<'a> {
    SetupInputs {
        base_digests: bases,
        setup,
        env,
        seed: Some("warm@1.0.0"),
        sandbox_name: "build",
        sandbox_suite: "bookworm",
        sandbox_mirror: "http://deb.debian.org/debian",
    }
}

#[test]
fn cache_keys_are_stable_and_input_bound() {
    let bases = vec!["base-digest".to_string()];
    let setup = vec!["echo hi".to_string()];
    let env = vec![("A".to_string(), "1".to_string())];
    assert_eq!(
        key_for(&inputs(&bases, &setup, &env)),
        key_for(&inputs(&bases, &setup, &env))
    );
    let changed_setup = vec!["echo bye".to_string()];
    assert_ne!(
        key_for(&inputs(&bases, &setup, &env)),
        key_for(&inputs(&bases, &changed_setup, &env))
    );
    let changed_env = vec![("A".to_string(), "2".to_string())];
    assert_ne!(
        key_for(&inputs(&bases, &setup, &env)),
        key_for(&inputs(&bases, &setup, &changed_env))
    );
}

#[test]
fn fetch_misses_and_hits_roundtrip() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-cache-{}", uuid::Uuid::new_v4()));
    let bases = vec!["base-digest".to_string()];
    let setup = vec!["echo hi".to_string()];
    let key = key_for(&inputs(&bases, &setup, &[]));
    let miss = state.join("miss");
    assert!(!fetch(&state, &key, &miss).expect("miss"));

    let snapshot = state.join("snapshot");
    std::fs::create_dir_all(snapshot.join("fs")).expect("fs");
    std::fs::create_dir_all(snapshot.join("home-upper")).expect("home-upper");
    std::fs::write(snapshot.join("fs").join("marker"), b"cached").expect("marker");
    store(&state, &key, &snapshot);

    let hit = state.join("hit");
    assert!(fetch(&state, &key, &hit).expect("hit"));
    assert_eq!(
        std::fs::read(hit.join("fs").join("marker")).expect("marker"),
        b"cached"
    );
    let _ = std::fs::remove_dir_all(state);
}
