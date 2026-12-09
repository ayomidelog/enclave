use super::*;

fn temp_state(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-remote-token-test-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&path).expect("state");
    path
}

#[test]
fn mint_validate_list_and_revoke_round_trip() {
    let state = temp_state("round-trip");
    let (id, secret) = mint_token(&state, 1001, "ci", Some("alpha"), Some(3600)).expect("mint");
    assert!(secret.starts_with("enk_"));

    let identity = validate_token(&state, &secret)
        .expect("validate")
        .expect("valid token");
    assert_eq!(identity.uid, 1001);
    assert_eq!(identity.project.as_deref(), Some("alpha"));
    assert_eq!(identity.token_id, id);

    let listed = list_tokens(&state, 1001).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].name, "ci");
    // The file holds the hash, never the value.
    let stored = std::fs::read_to_string(
        state
            .join("auth")
            .join("remote-tokens")
            .join(format!("{id}.json")),
    )
    .expect("token file");
    assert!(!stored.contains(&secret));
    assert!(list_tokens(&state, 1002).expect("list other").is_empty());

    assert!(revoke_token(&state, 1001, &id).expect("revoke"));
    assert!(validate_token(&state, &secret)
        .expect("validate after revoke")
        .is_none());
    assert!(!revoke_token(&state, 1001, &id).expect("revoke again"));
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn unknown_expired_and_foreign_values_are_rejected() {
    let state = temp_state("reject");
    assert!(validate_token(&state, "enk_bogus")
        .expect("validate")
        .is_none());
    assert!(validate_token(&state, "not-a-token")
        .expect("validate")
        .is_none());

    let (_id, secret) = mint_token(&state, 1001, "short", None, Some(0)).expect("mint");
    assert!(
        validate_token(&state, &secret).expect("validate").is_none(),
        "an expired token must not validate"
    );

    // Revoking another uid's token reports missing rather than deleting it.
    let (other_id, other_secret) = mint_token(&state, 1002, "theirs", None, None).expect("mint");
    assert!(!revoke_token(&state, 1001, &other_id).expect("revoke foreign"));
    assert!(validate_token(&state, &other_secret)
        .expect("validate")
        .is_some());
    let _ = std::fs::remove_dir_all(state);
}
