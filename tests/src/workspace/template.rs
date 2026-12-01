use super::*;

#[test]
fn resolves_exact_versions_and_semver_ranges() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-resolve-{}", uuid::Uuid::new_v4()));
    let root = state.join("templates/node");
    for version in ["1.0.0", "1.3.0", "1.10.0", "2.0.0", "custom"] {
        std::fs::create_dir_all(root.join(version)).expect("version dir");
    }
    assert_eq!(
        resolve_template_version(&state, "node", "1.3.0").expect("exact"),
        "1.3.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "^1").expect("caret"),
        "1.10.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "~1.3").expect("tilde"),
        "1.3.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "custom").expect("non-semver exact"),
        "custom"
    );
    assert!(resolve_template_version(&state, "node", "^3").is_err());
    assert!(resolve_template_version(&state, "missing", "^1").is_err());
    let _ = std::fs::remove_dir_all(state);
}
