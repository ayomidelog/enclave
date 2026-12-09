use super::*;
use crate::workspace::{TemplateManifest, TemplateSpec, TemplateWorkspace};

#[test]
fn resolves_exact_versions_and_semver_ranges() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-resolve-{}", uuid::Uuid::new_v4()));
    let root = state.join("templates/node");
    for version in ["1.0.0", "1.3.0", "1.10.0", "2.0.0", "custom"] {
        std::fs::create_dir_all(root.join(version)).expect("version dir");
    }
    assert_eq!(
        resolve_template_version(&state, "node", "1.3.0", None)
            .expect("exact")
            .1,
        "1.3.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "^1", None)
            .expect("caret")
            .1,
        "1.10.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "~1.3", None)
            .expect("tilde")
            .1,
        "1.3.0"
    );
    assert_eq!(
        resolve_template_version(&state, "node", "custom", None)
            .expect("non-semver exact")
            .1,
        "custom"
    );
    assert!(resolve_template_version(&state, "node", "^3", None).is_err());
    assert!(resolve_template_version(&state, "missing", "^1", None).is_err());
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn scope_precedence_prefers_project_over_user_over_system() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-scope-{}", uuid::Uuid::new_v4()));
    let uid = unsafe { libc::geteuid() as u32 };
    for (root, version) in [
        (state.join("templates"), "1.0.0"),
        (
            state.join("users").join(uid.to_string()).join("templates"),
            "2.0.0",
        ),
    ] {
        let dir = root.join("node").join(version);
        std::fs::create_dir_all(&dir).expect("version dir");
        let manifest = serde_json::json!({
            "name": "node",
            "version": version,
            "project": "default",
            "created_at": "2026-01-01T00:00:00.000Z",
            "source_sandbox": "sandbox",
            "source_workspace": "workspace",
            "workspace": {
                "limits": {},
                "auth_providers": [],
                "owner": null,
                "env_tokens": [],
                "clear_tmp_on_restart": false,
                "keep_running": false,
                "idle_stop_after_secs": null,
                "destroy_after_secs": null,
                "network_policy": {}
            }
        });
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("manifest json"),
        )
        .expect("manifest");
    }
    let (scope, version) = resolve_template_version(&state, "node", "^1", None).expect("project");
    assert_eq!(scope, TemplateScope::Project);
    assert_eq!(version, "1.0.0");
    let (scope, version) =
        resolve_template_version(&state, "node", "^2", None).expect("user fallback");
    assert_eq!(scope, TemplateScope::User);
    assert_eq!(version, "2.0.0");
    assert!(resolve_template_version(&state, "node", "^1", Some(TemplateScope::User)).is_err());
    let entries = list(&state, None).expect("merged list");
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|entry| entry.scope == "project"));
    assert!(entries.iter().any(|entry| entry.scope == "user"));
    let _ = std::fs::remove_dir_all(state);
}

fn stored_manifest(name: &str, version: &str, definition: TemplateSpec) -> TemplateManifest {
    TemplateManifest {
        name: name.to_string(),
        version: version.to_string(),
        project: crate::project::DEFAULT_PROJECT.to_string(),
        created_at: "2026-01-01T00:00:00.000Z".to_string(),
        source_sandbox: "sandbox".to_string(),
        source_workspace: "workspace".to_string(),
        workspace: TemplateWorkspace {
            limits: crate::workspace::WorkspaceLimits::default(),
            auth_providers: Vec::new(),
            owner: None,
            env_tokens: Vec::new(),
            clear_tmp_on_restart: false,
            keep_running: false,
            idle_stop_after_secs: None,
            destroy_after_secs: None,
            network_policy: crate::network::policy::WorkspaceNetworkPolicy::default(),
            netpolicy_layer: None,
        },
        definition: Some(definition),
        provenance: None,
        snapshot_digest: format!("snapshot-{name}"),
        digest: String::new(),
        scope: String::new(),
    }
}

fn write_template(state: &std::path::Path, manifest: &TemplateManifest) {
    let dir = state
        .join("templates")
        .join(&manifest.name)
        .join(&manifest.version);
    std::fs::create_dir_all(dir.join("fs")).expect("fs dir");
    std::fs::create_dir_all(dir.join("home-upper")).expect("home-upper dir");
    let mut manifest = manifest.clone();
    manifest.digest = manifest_digest(&manifest);
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("manifest json"),
    )
    .expect("manifest file");
}

#[test]
fn extends_resolves_transitively_and_records_a_lockfile() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-chain-{}", uuid::Uuid::new_v4()));
    let base = TemplateSpec::parse(
        "[template]\nname = \"c\"\nversion = \"1.0.0\"\n[template.workspace]\nenv = { FROM_C = \"c\" }\n",
    )
    .expect("base spec");
    let middle = TemplateSpec::parse(
        "[template]\nname = \"b\"\nversion = \"1.0.0\"\nextends = \"c@^1\"\n[template.workspace]\nenv = { FROM_B = \"b\" }\n",
    )
    .expect("middle spec");
    write_template(&state, &stored_manifest("c", "1.0.0", base));
    write_template(&state, &stored_manifest("b", "1.0.0", middle));
    let top = TemplateSpec::parse(
        "[template]\nname = \"a\"\nversion = \"1.0.0\"\nextends = \"b@^1\"\n[template.workspace]\nenv = { FROM_A = \"a\" }\n",
    )
    .expect("top spec");

    let (merged, bases) = build::resolve_extends(&state, top).expect("resolve");
    assert_eq!(
        merged.workspace.env.get("FROM_A").map(String::as_str),
        Some("a")
    );
    assert_eq!(
        merged.workspace.env.get("FROM_B").map(String::as_str),
        Some("b")
    );
    assert_eq!(
        merged.workspace.env.get("FROM_C").map(String::as_str),
        Some("c")
    );
    assert!(merged.extends.is_none());
    assert_eq!(bases.len(), 2);
    assert_eq!(&bases[0].name, "b");
    assert_eq!(&bases[0].requirement, "b@^1");
    assert_eq!(&bases[1].name, "c");
    assert_eq!(&bases[1].requirement, "c@^1");
    assert!(!bases[0].digest.is_empty() && !bases[1].digest.is_empty());

    let dir = state.join("templates").join("a").join("1.0.0");
    std::fs::create_dir_all(dir.join("fs")).expect("fs dir");
    std::fs::create_dir_all(dir.join("home-upper")).expect("home-upper dir");
    let mut manifest = stored_manifest(
        "a",
        "1.0.0",
        TemplateSpec::parse("[template]\nname = \"a\"\nversion = \"1.0.0\"\n").expect("spec"),
    );
    install_manifest(&dir, &mut manifest, &bases).expect("install");
    assert!(!manifest.digest.is_empty());
    assert!(!manifest.snapshot_digest.is_empty());
    let lockfile = read_lockfile(&dir)
        .expect("read lockfile")
        .expect("lockfile");
    assert_eq!(lockfile.template, "a@1.0.0");
    assert_eq!(lockfile.digest, manifest.digest);
    assert_eq!(lockfile.bases.len(), 2);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn extends_cycles_are_rejected() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-cycle-{}", uuid::Uuid::new_v4()));
    let looping = TemplateSpec::parse(
        "[template]\nname = \"loop\"\nversion = \"1.0.0\"\nextends = \"loop@^1\"\n",
    )
    .expect("spec");
    write_template(&state, &stored_manifest("loop", "1.0.0", looping.clone()));
    let error = build::resolve_extends(&state, looping).expect_err("self cycle");
    assert!(format!("{error:#}").contains("cycle"), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn manifest_digest_is_stable_and_content_bound() {
    let manifest = stored_manifest(
        "node",
        "1.0.0",
        TemplateSpec::parse("[template]\nname = \"node\"\nversion = \"1.0.0\"\n").expect("spec"),
    );
    assert_eq!(manifest_digest(&manifest), manifest_digest(&manifest));
    let mut changed = manifest.clone();
    changed.version = "1.0.1".to_string();
    assert_ne!(manifest_digest(&manifest), manifest_digest(&changed));
}
