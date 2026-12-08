use super::*;

#[test]
fn unsafe_plugin_names_are_refused() {
    assert!(is_safe_name("vault-github"));
    assert!(is_safe_name("auth.v2_final"));
    assert!(!is_safe_name(""));
    assert!(!is_safe_name("../escape"));
    assert!(!is_safe_name("a/b"));
    assert!(!is_safe_name("a b"));
}
