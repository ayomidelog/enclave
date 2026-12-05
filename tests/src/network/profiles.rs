use super::*;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{Layer, RawLayerDocument, RawListReference};
use enclave_netpolicy::rule::Action;
use std::collections::BTreeMap;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-profiles-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

fn list_reference(reference: &str) -> RawListReference {
    RawListReference {
        reference: reference.to_string(),
        action: Action::Deny,
        exceptions: Vec::new(),
        categories: Vec::new(),
    }
}

fn profile_doc(name: &str, refs: &[&str]) -> ProfileDoc {
    ProfileDoc {
        name: name.to_string(),
        description: String::new(),
        lists: refs.iter().map(|name| list_reference(name)).collect(),
    }
}

#[test]
fn profiles_round_trip_and_validate() {
    let dir = state_dir("roundtrip");
    assert!(read_profile(&dir, "missing").expect("read").is_none());
    assert!(read_profile(&dir, "../x").is_err());
    write_profile(&dir, "strict", &profile_doc("strict", &["ads@1"])).expect("write");
    let doc = read_profile(&dir, "strict")
        .expect("read")
        .expect("present");
    assert_eq!(doc.lists.len(), 1);
    assert_eq!(list_profiles(&dir), vec!["strict".to_string()]);
    // Name mismatch and malformed references refuse.
    assert!(write_profile(&dir, "strict", &profile_doc("other", &[])).is_err());
    assert!(write_profile(&dir, "bad", &profile_doc("bad", &["noversion"])).is_err());
    assert!(write_profile(&dir, "../x", &profile_doc("../x", &[])).is_err());
    delete_profile(&dir, "strict").expect("delete");
    assert!(list_profiles(&dir).is_empty());
    assert!(delete_profile(&dir, "strict").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

fn bundle_with(lists: Vec<RawListReference>, profiles: Vec<String>) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists,
            profiles,
            ceiling: None,
            ingress: Default::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode: enclave_netpolicy::policy::Mode::Enforce,
        enforcement: enclave_netpolicy::rule::EnforcementLevel::Ip,
        dns: Default::default(),
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    }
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

/// A registry workspace whose stored policy includes `profiles`.
fn registry_with_profiles(dir: &std::path::Path, workspace: &str, profiles: &[&str]) {
    let workspace_path = dir.join(format!("ws-{workspace}"));
    std::fs::create_dir_all(&workspace_path).expect("ws dir");
    let doc = serde_json::json!({
        "generation": 1,
        "bundle": {
            "layers": {"workspace": {"profiles": profiles}},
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
fn deletes_refuse_included_profiles() {
    let dir = state_dir("guard");
    write_profile(&dir, "strict", &profile_doc("strict", &["ads@1"])).expect("write");
    registry_with_profiles(&dir, "one", &["strict"]);
    assert_eq!(
        profile_references(&dir, "strict"),
        vec!["sb/one".to_string()]
    );
    let error = delete_profile(&dir, "strict").expect_err("included");
    assert!(error.to_string().contains("sb/one"), "{error:#}");
    registry_with_profiles(&dir, "one", &[]);
    delete_profile(&dir, "strict").expect("free drops");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expansion_orders_explicit_first_then_profiles() {
    let dir = state_dir("expand");
    write_profile(&dir, "one", &profile_doc("one", &["a@1", "b@2"])).expect("one");
    write_profile(&dir, "two", &profile_doc("two", &["c@3"])).expect("two");
    let mut bundle = bundle_with(
        vec![list_reference("z@9")],
        vec!["one".to_string(), "two".to_string()],
    );
    expand_profiles(&dir, &mut bundle).expect("expands");
    let layer = &bundle.layers[&Layer::Workspace];
    let refs: Vec<&str> = layer
        .lists
        .iter()
        .map(|list| list.reference.as_str())
        .collect();
    assert_eq!(refs, vec!["z@9", "a@1", "b@2", "c@3"]);
    assert!(layer.profiles.is_empty());
    // Unknown profiles fail closed.
    let mut bundle = bundle_with(Vec::new(), vec!["missing".to_string()]);
    assert!(expand_profiles(&dir, &mut bundle).is_err());
    // Bundles without profiles pass through untouched.
    let mut bundle = bundle_with(vec![list_reference("z@9")], Vec::new());
    expand_profiles(&dir, &mut bundle).expect("no-op");
    assert_eq!(bundle.layers[&Layer::Workspace].lists.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
