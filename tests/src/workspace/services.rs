
use super::*;

#[test]
fn service_names_combine_workspace_sandbox_and_domain() {
    assert_eq!(service_name("db", "shop"), "db.shop.enclave");
}

#[test]
fn block_replace_preserves_operator_lines() {
    let existing = "127.0.0.1 localhost\n# enclave-services begin (managed; do not edit)\n10.0.0.2 old.shop.enclave\n# enclave-services end\n10.9.9.9 custom.local\n";
    let updated = apply_hosts_block(existing, "# enclave-services begin (managed; do not edit)\n10.0.0.3 db.shop.enclave\n# enclave-services end\n");
    assert!(updated.contains("127.0.0.1 localhost"));
    assert!(updated.contains("10.9.9.9 custom.local"));
    assert!(updated.contains("10.0.0.3 db.shop.enclave"));
    assert!(!updated.contains("old.shop.enclave"));
    assert_eq!(updated.matches(BLOCK_BEGIN).count(), 1);
}

#[test]
fn missing_block_is_appended() {
    let updated = apply_hosts_block(
        "127.0.0.1 localhost\n",
        "# enclave-services begin (managed; do not edit)\n# enclave-services end\n",
    );
    assert!(updated.starts_with("127.0.0.1 localhost\n"));
    assert!(updated.contains(BLOCK_BEGIN));
}

#[test]
fn torn_block_is_repaired() {
    let existing = "127.0.0.1 localhost\n# enclave-services begin (managed; do not edit)\n10.0.0.2 old.shop.enclave\n";
    let updated = apply_hosts_block(
        existing,
        "# enclave-services begin (managed; do not edit)\n# enclave-services end\n",
    );
    assert!(updated.contains("127.0.0.1 localhost"));
    assert!(!updated.contains("old.shop.enclave"));
    assert_eq!(updated.matches(BLOCK_BEGIN).count(), 1);
}
