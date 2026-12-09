use super::*;
use std::path::PathBuf;

fn template_dir(state: &std::path::Path) -> PathBuf {
    let dir = state.join("templates").join("node").join("1.0.0");
    std::fs::create_dir_all(dir.join("fs")).expect("fs dir");
    std::fs::create_dir_all(dir.join("home-upper")).expect("home-upper dir");
    std::fs::write(dir.join("fs").join("marker"), b"payload").expect("marker");
    let mut manifest = crate::workspace::TemplateManifest {
        name: "node".to_string(),
        version: "1.0.0".to_string(),
        project: crate::project::DEFAULT_PROJECT.to_string(),
        created_at: "2026-01-01T00:00:00.000Z".to_string(),
        source_sandbox: "sandbox".to_string(),
        source_workspace: "workspace".to_string(),
        workspace: crate::workspace::TemplateWorkspace {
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
        definition: None,
        provenance: None,
        snapshot_digest: String::new(),
        digest: String::new(),
        scope: String::new(),
    };
    super::super::install_manifest(&dir, &mut manifest, &[]).expect("install");
    dir
}

#[test]
fn export_import_roundtrip_preserves_the_digest() {
    let state = std::env::temp_dir().join(format!(
        "enclave-template-registry-{}",
        uuid::Uuid::new_v4()
    ));
    template_dir(&state);
    let archive = state.join("node.tar.gz");
    let exported = export_template(&state, "node", "1.0.0", None, &archive).expect("export");
    assert!(!exported.digest.is_empty());

    std::fs::remove_dir_all(state.join("templates")).expect("remove originals");
    let imported = import_template(&state, &archive, TemplateScope::Project).expect("import");
    assert_eq!(imported.digest, exported.digest);
    assert_eq!(imported.name, "node");

    let again = import_template(&state, &archive, TemplateScope::Project).expect("idempotent");
    assert_eq!(again.digest, exported.digest);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn import_rejects_a_tampered_tree() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-tamper-{}", uuid::Uuid::new_v4()));
    template_dir(&state);
    let archive = state.join("node.tar.gz");
    export_template(&state, "node", "1.0.0", None, &archive).expect("export");

    let tamper = state.join("tamper");
    std::fs::create_dir_all(&tamper).expect("tamper dir");
    extract_archive(&archive, &tamper).expect("extract");
    std::fs::write(tamper.join("node-1.0.0/fs/marker"), b"evil").expect("tamper");
    let evil = state.join("evil.tar.gz");
    write_archive(&tamper.join("node-1.0.0"), &evil).expect("repack");

    std::fs::remove_dir_all(state.join("templates")).expect("remove originals");
    let error = import_template(&state, &evil, TemplateScope::Project).expect_err("tampered");
    assert!(
        format!("{error:#}").contains("recorded digest"),
        "{error:#}"
    );
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn fetch_accepts_file_urls_with_a_digest_pin() {
    let state =
        std::env::temp_dir().join(format!("enclave-template-fetch-{}", uuid::Uuid::new_v4()));
    template_dir(&state);
    let archive = state.join("node.tar.gz");
    let exported = export_template(&state, "node", "1.0.0", None, &archive).expect("export");
    std::fs::remove_dir_all(state.join("templates")).expect("remove originals");

    let bytes = std::fs::read(&archive).expect("read archive");
    let mut digest = sha2::Sha256::new();
    digest.update(&bytes);
    let pin = format!("sha256:{:x}", digest.finalize());
    let fetched = fetch_template(
        &state,
        FetchSource::Url(&format!("file://{}", archive.display())),
        Some(&pin),
        TemplateScope::Project,
    )
    .expect("fetch");
    assert_eq!(fetched.digest, exported.digest);

    let error = fetch_template(
        &state,
        FetchSource::Url(&format!("file://{}", archive.display())),
        Some("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
        TemplateScope::Project,
    )
    .expect_err("wrong pin");
    assert!(format!("{error:#}").contains("digest pin"), "{error:#}");

    let error = fetch_template(
        &state,
        FetchSource::Url("http://example.test/node.tar.gz"),
        None,
        TemplateScope::Project,
    )
    .expect_err("cleartext");
    assert!(format!("{error:#}").contains("https://"), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn git_fetch_refuses_command_transports_and_option_like_revs() {
    for url in [
        "ext::sh -c id",
        "fd::0",
        "-oProxyCommand=id",
        "http://example.test/repo.git",
        "https://example.test/repo.git\nid",
    ] {
        assert!(validate_git_url(url).is_err(), "must refuse {url:?}");
    }
    for url in [
        "https://example.test/repo.git",
        "ssh://git@example.test/repo.git",
        "git@example.test:org/repo.git",
        "file:///srv/repos/node.git",
    ] {
        assert!(validate_git_url(url).is_ok(), "must admit {url:?}");
    }
    assert!(validate_git_rev("--upload-pack=touch pwned").is_err());
    assert!(validate_git_rev("").is_err());
    assert!(validate_git_rev("v1.2.3").is_ok());
}

#[test]
fn fetch_staging_dirs_are_created_unique() {
    let first = temporary_dir("template-fetch-test");
    let second = temporary_dir("template-fetch-test");
    assert_ne!(first, second);
    assert!(first.is_dir() && second.is_dir());
    let _ = std::fs::remove_dir_all(&first);
    let _ = std::fs::remove_dir_all(&second);
}
