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
    // A tampered channel (pointing at a missing version) is repaired by
    // recompiling the embedded content as a new version and moving the
    // channel to it, instead of failing every apply that resolves the
    // built-in.
    let mut manifest = read_manifest(&dir, BUILTIN_DOH_NAMES)
        .expect("read")
        .expect("manifest");
    manifest
        .channels
        .insert(BUILTIN_CHANNEL.to_string(), "9".to_string());
    write_manifest(&dir, &manifest).expect("tamper");
    let repaired = ensure_builtin(&dir, BUILTIN_DOH_NAMES).expect("repairs");
    assert_eq!(repaired.version, "2");
    assert_eq!(repaired.digest, names.digest);
    // A stored digest that no longer matches the embedded text (the binary
    // upgrade case) refreshes the same way.
    let mut manifest = read_manifest(&dir, BUILTIN_DOH_NAMES)
        .expect("read")
        .expect("manifest");
    for record in manifest.versions.values_mut() {
        record.digest = "0".repeat(64);
    }
    write_manifest(&dir, &manifest).expect("tamper");
    let refreshed = ensure_builtin(&dir, BUILTIN_DOH_NAMES).expect("refreshes");
    assert_eq!(refreshed.version, "3");
    assert_eq!(refreshed.digest, names.digest);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_builtins_seed_with_expected_contents() {
    let dir = state_dir("builtin-new");
    for name in [
        BUILTIN_CLOUD_METADATA_NAMES,
        BUILTIN_CLOUD_METADATA_NETWORKS,
        BUILTIN_LOCAL_NAMES,
        BUILTIN_PACKAGE_REGISTRIES,
    ] {
        assert!(is_builtin(name), "{name} is builtin");
        let resolved = ensure_builtin(&dir, name).expect("seeds");
        assert_eq!(resolved.version, "1");
        assert!(resolved.entry_count > 0, "{name} is non-empty");
    }
    let meta = ensure_builtin(&dir, BUILTIN_CLOUD_METADATA_NAMES).expect("seeds");
    assert_eq!(meta.entry_count, 3);
    let nets = ensure_builtin(&dir, BUILTIN_CLOUD_METADATA_NETWORKS).expect("seeds");
    assert_eq!(nets.entry_count, 3);
    let local = ensure_builtin(&dir, BUILTIN_LOCAL_NAMES).expect("seeds");
    assert_eq!(local.entry_count, 5);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn registries_builtin_mirrors_the_preset_domains() {
    use std::collections::BTreeSet;
    // The builtin list and the preset carry the same registry names;
    // change both together, never one alone.
    let text = builtin_text(BUILTIN_PACKAGE_REGISTRIES).expect("embedded");
    let listed: BTreeSet<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let preset = enclave_netpolicy::preset::preset("package-registries").expect("preset");
    let bundle = (preset.bundle)();
    let mut from_preset = BTreeSet::new();
    for layer in bundle.layers.values() {
        for rule in &layer.rules {
            from_preset.extend(rule.domains.iter().map(String::as_str));
        }
    }
    assert_eq!(listed, from_preset);
}

#[test]
fn merge_adds_appends_and_removes_drop_exact_lines() {
    let source = "# keep me\na.test\n\nb.test\n";
    let merged = merge_entries(
        source,
        &["c.test".to_string()],
        &["b.test".to_string(), "missing.test".to_string()],
    );
    assert_eq!(merged, "# keep me\na.test\n\nc.test\n");
    // Empty merges round-trip with a trailing newline.
    assert_eq!(merge_entries("a.test", &[], &[]), "a.test\n");
    assert_eq!(merge_entries("", &[], &[]), "");
    assert!(sniffed_json("  [{\"domain\": \"a.test\"}]"));
    assert!(sniffed_json("{\"entries\": []}"));
    assert!(!sniffed_json("a.test\n"));
    assert!(!sniffed_json(""));
}

fn workspace_meta(
    id: &str,
    workspace_path: &std::path::Path,
) -> crate::workspace::WorkspaceMetadata {
    crate::workspace::WorkspaceMetadata {
        id: id.to_string(),
        sandbox_id: "sb".to_string(),
        name: id.to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: workspace_path.to_string_lossy().to_string(),
        filesystem_path: String::new(),
        filesystem_mount_target: "/home".to_string(),
        home_mount_source_path: None,
        sandbox_rootfs_path: String::new(),
        overlay_home_base_path: String::new(),
        overlay_home_upper_path: String::new(),
        overlay_home_work_path: String::new(),
        overlay_home_merged_path: String::new(),
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        status: Default::default(),
        runtime_pid: None,
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: Default::default(),
        assigned_ip: None,
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    }
}

/// A registry workspace whose stored policy references `refs`.
fn registry_with_doc(dir: &std::path::Path, workspace: &str, refs: &[&str]) {
    let workspace_path = dir.join(format!("ws-{workspace}"));
    std::fs::create_dir_all(&workspace_path).expect("ws dir");
    let lists = refs
        .iter()
        .map(|reference| serde_json::json!({"use": reference, "action": "deny"}))
        .collect::<Vec<_>>();
    let doc = serde_json::json!({
        "generation": 1,
        "bundle": {
            "layers": {"workspace": {"lists": lists}},
            "mode": "enforce",
            "enforcement": "ip",
        },
    });
    std::fs::write(
        workspace_path.join("netpolicy.json"),
        serde_json::to_string(&doc).unwrap(),
    )
    .expect("doc");
    crate::registry::with_registry_mut(dir, |registry| {
        let sandbox = registry
            .sandboxes
            .entry("sb".to_string())
            .or_insert_with(|| crate::registry::RegistrySandbox {
                metadata: crate::sandbox::SandboxMetadata {
                    id: "sb".to_string(),
                    name: "sb".to_string(),
                    ..Default::default()
                },
                workspaces: Default::default(),
            });
        sandbox.workspaces.insert(
            workspace.to_string(),
            workspace_meta(workspace, &workspace_path),
        );
        Ok(())
    })
    .expect("registry");
}

#[test]
fn references_scan_names_consumers_and_narrow_to_pins() {
    let dir = state_dir("refs");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    registry_with_doc(&dir, "one", &["ads@1"]);
    registry_with_doc(&dir, "two", &["ads@stable", "other@1"]);
    let refs = list_references(&dir, "ads", None);
    assert_eq!(refs, vec!["sb/one (ads@1)", "sb/two (ads@stable)"]);
    // Narrowing matches exact pins only; channel followers leave via
    // channel moves, never by deleting the version under them.
    assert_eq!(
        list_references(&dir, "ads", Some("1")),
        vec!["sb/one (ads@1)"]
    );
    assert!(list_references(&dir, "ads", Some("2")).is_empty());
    assert!(list_references(&dir, "missing", None).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deletes_refuse_builtins_references_and_pins() {
    let dir = state_dir("deletes");
    assert!(delete_list(&dir, "missing").is_err());
    assert!(delete_list(&dir, BUILTIN_DOH_NAMES).is_err());
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\nb.test\n", false).expect("v2");
    set_channel(&dir, "ads", "stable", "2").expect("channel");
    registry_with_doc(&dir, "one", &["ads@stable"]);
    // Referenced lists refuse with the consumer named.
    let error = delete_list(&dir, "ads").expect_err("referenced");
    assert!(
        error.to_string().contains("sb/one (ads@stable)"),
        "{error:#}"
    );
    // Channel targets refuse even unreferenced; move first.
    registry_with_doc(&dir, "one", &["other@1"]);
    assert!(delete_version(&dir, "ads", "2").is_err());
    assert!(delete_version(&dir, "ads", "99").is_err());
    assert!(delete_version(&dir, "ads", "../x").is_err());
    assert!(delete_version(&dir, "missing", "1").is_err());
    set_channel(&dir, "ads", "stable", "1").expect("move");
    delete_version(&dir, "ads", "2").expect("unpinned drops");
    assert!(!list_dir(&dir, "ads").join("snap/2.snap").exists());
    // Exact pins refuse; the last version refuses too.
    registry_with_doc(&dir, "one", &["ads@1"]);
    let error = delete_version(&dir, "ads", "1").expect_err("last");
    assert!(error.to_string().contains("delete the list"), "{error:#}");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v3");
    set_channel(&dir, "ads", "stable", "3").expect("move off");
    let error = delete_version(&dir, "ads", "1").expect_err("pinned");
    assert!(error.to_string().contains("sb/one (ads@1)"), "{error:#}");
    registry_with_doc(&dir, "one", &["other@1"]);
    let dropped = delete_list(&dir, "ads").expect("unreferenced drops");
    assert_eq!(dropped, 2);
    assert!(!list_dir(&dir, "ads").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prune_spares_pins_channels_and_keep() {
    let dir = state_dir("prune");
    compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    compile_version(&dir, "ads", ListFormat::Plain, "b.test\n", false).expect("v2");
    compile_version(&dir, "ads", ListFormat::Plain, "c.test\n", false).expect("v3");
    set_channel(&dir, "ads", "stable", "3").expect("channel");
    registry_with_doc(&dir, "one", &["ads@1"]);
    let dropped = prune_versions(&dir, "ads", 1).expect("prune");
    assert_eq!(dropped, vec!["2".to_string()]);
    // v1 survives on its pin (a pruned pin would fail its next
    // resolve), v3 on channel and keep; only v2 drops.
    let manifest = read_manifest(&dir, "ads").expect("read").expect("manifest");
    let kept: Vec<&str> = {
        let mut kept: Vec<&str> = manifest.versions.keys().map(String::as_str).collect();
        kept.sort();
        kept
    };
    assert_eq!(kept, vec!["1", "3"]);
    assert!(resolve(&dir, "ads", "1").is_ok());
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
            profiles: Vec::new(),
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
