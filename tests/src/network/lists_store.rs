use super::*;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-lists-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

#[test]
fn names_reject_traversal_and_blanks() {
    assert!(valid_name("ads-and-trackers"));
    assert!(valid_name("team.block_v2"));
    assert!(!valid_name(""));
    assert!(!valid_name("../escape"));
    assert!(!valid_name("a/b"));
    assert!(!valid_name("UPPER"));
    assert!(!valid_name("has space"));
}

#[test]
fn compile_versions_monotonically_and_resolve() {
    let dir = state_dir("versions");
    let first = compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    assert_eq!(first.version.as_str(), "1");
    assert_eq!(first.entries, 1);
    assert!(!first.digest.is_empty());
    let second =
        compile_version(&dir, "ads", ListFormat::Plain, "a.test\nb.test\n", false).expect("v2");
    assert_eq!(second.version.as_str(), "2");
    assert_eq!(second.entries, 2);
    assert_ne!(first.digest, second.digest);
    let resolved = resolve(&dir, "ads", "2").expect("resolves");
    assert_eq!(resolved.version, "2");
    assert_eq!(resolved.entry_count, 2);
    assert!(resolved.path.is_file());
    // Snapshot bytes load back through the netpolicy loader.
    let bytes = std::fs::read(&resolved.path).expect("read snap");
    let entries = enclave_netpolicy::lists::snapshot::load(&bytes).expect("loads");
    assert_eq!(entries.len(), 2);
    assert!(resolve(&dir, "ads", "9").is_err());
    assert!(resolve(&dir, "missing", "1").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_and_bad_names_fail_compile() {
    let dir = state_dir("strict");
    assert!(compile_version(&dir, "../x", ListFormat::Plain, "a.test\n", false).is_err());
    assert!(compile_version(&dir, "ok", ListFormat::Plain, "a.test\nbad name\n", true).is_err());
    // Non-strict keeps the good line.
    let record =
        compile_version(&dir, "ok", ListFormat::Plain, "a.test\nbad name\n", false).expect("loads");
    assert_eq!(record.entries, 1);
    assert_eq!(record.rejected, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn builtins_seed_once_and_repair_their_channel() {
    let dir = state_dir("builtin");
    assert!(is_builtin(BUILTIN_DOH_NAMES));
    assert!(is_builtin(BUILTIN_DOH_NETWORKS));
    assert!(!is_builtin("ads"));
    assert!(ensure_builtin(&dir, "ads").is_err());
    let names = ensure_builtin(&dir, BUILTIN_DOH_NAMES).expect("seeds");
    assert_eq!(names.version, "1");
    assert_eq!(names.entry_count, 8);
    let networks = ensure_builtin(&dir, BUILTIN_DOH_NETWORKS).expect("seeds");
    assert_eq!(networks.version, "1");
    assert_eq!(networks.entry_count, 25);
    // Second call neither recompiles nor moves the channel.
    let again = ensure_builtin(&dir, BUILTIN_DOH_NAMES).expect("idempotent");
    assert_eq!(again.version, "1");
    assert_eq!(again.digest, names.digest);
    // A tampered channel repairs to the latest version instead of
    // failing every apply that resolves the built-in.
    let mut manifest = read_manifest(&dir, BUILTIN_DOH_NAMES)
        .expect("read")
        .expect("manifest");
    manifest
        .channels
        .insert(BUILTIN_CHANNEL.to_string(), "9".to_string());
    write_manifest(&dir, &manifest).expect("tamper");
    let repaired = ensure_builtin(&dir, BUILTIN_DOH_NAMES).expect("repairs");
    assert_eq!(repaired.version, "1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn references_split_and_validate() {
    assert_eq!(
        split_reference("ads@3"),
        Some(("ads".to_string(), "3".to_string()))
    );
    assert_eq!(split_reference("noversion"), None);
    assert_eq!(split_reference("ads@"), None);
    assert_eq!(split_reference("@3"), None);
    assert_eq!(split_reference("../x@1"), None);
}

#[test]
fn rewrite_resolves_channels_to_exact_pins() {
    use enclave_netpolicy::compiler::RawPolicyBundle;
    use enclave_netpolicy::policy::{Layer, RawLayerDocument, RawListReference};
    use enclave_netpolicy::rule::{Action, EnforcementLevel};
    use std::collections::BTreeMap;

    let dir = state_dir("rewrite");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\nb.test\n", false).expect("v2");
    set_channel(&dir, "ads", "stable", "2").expect("channel");
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: vec![RawListReference {
                reference: "ads@stable".to_string(),
                action: Action::Deny,
                exceptions: Vec::new(),
                categories: Vec::new(),
            }],
            ceiling: None,
            ingress: Default::default(),
        },
    );
    let mut bundle = RawPolicyBundle {
        layers,
        mode: enclave_netpolicy::policy::Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: Default::default(),
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    };
    rewrite_refs_to_exact(&dir, &mut bundle).expect("rewrites");
    assert_eq!(bundle.layers[&Layer::Workspace].lists[0].reference, "ads@2");
    // Moving the channel re-resolves on the next rewrite.
    set_channel(&dir, "ads", "stable", "1").expect("move");
    bundle.layers.get_mut(&Layer::Workspace).unwrap().lists[0].reference = "ads@stable".to_string();
    rewrite_refs_to_exact(&dir, &mut bundle).expect("rewrites again");
    assert_eq!(bundle.layers[&Layer::Workspace].lists[0].reference, "ads@1");
    // A dangling channel fails the apply closed.
    bundle.layers.get_mut(&Layer::Workspace).unwrap().lists[0].reference = "ads@beta".to_string();
    assert!(rewrite_refs_to_exact(&dir, &mut bundle).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
