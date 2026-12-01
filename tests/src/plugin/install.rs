use std::fs;

use super::*;

fn source_plugin(state: &Path, version: &str) -> PathBuf {
    let source = state.join(format!("source-{version}"));
    fs::create_dir_all(&source).expect("source");
    let script = source.join("check.sh");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\nread line\nprintf '%s\\n' '{{\"result\":{{\"decision\":\"allow\"}},\"version\":\"{version}\"}}'\n"
        ),
    );
    write_manifest(
        &source.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"installed-policy\"\nversion = \"{version}\"\nkind = \"policy\"\ncommand = \"check.sh\"\ntimeout_secs = 5\n"
        ),
    );
    source
}

#[test]
fn install_is_atomic_and_preserves_enable_state() {
    let state = temp_state("install");
    let source = source_plugin(&state, "1");
    let installed = install(&state, &source).expect("install");
    assert_eq!(installed.name, "installed-policy");
    assert_eq!(installed.version, "1");
    assert!(state.join("plugins/installed-policy/plugin.toml").is_file());

    fs::write(source.join("check.sh"), "#!/bin/sh\nread line\nexit 0\n").expect("source change");
    let listed = list(&state).expect("list");
    let plugin = listed
        .iter()
        .find(|plugin| plugin.name == "installed-policy")
        .expect("installed plugin");
    assert_eq!(plugin.version, "1");
    assert!(
        fs::read_to_string(state.join("plugins/installed-policy/check.sh"))
            .expect("installed script")
            .contains("decision")
    );

    set_enabled(&state, "installed-policy", false).expect("disable");
    assert!(
        !list(&state)
            .expect("list")
            .into_iter()
            .find(|plugin| plugin.name == "installed-policy")
            .expect("plugin")
            .enabled
    );

    let replacement = source_plugin(&state, "2");
    install(&state, &replacement).expect("replace");
    let plugin = list(&state)
        .expect("list")
        .into_iter()
        .find(|plugin| plugin.name == "installed-policy")
        .expect("plugin");
    assert_eq!(plugin.version, "2");
    assert!(
        !plugin.enabled,
        "reinstall must preserve the disable override"
    );

    set_enabled(&state, "installed-policy", true).expect("enable");
    assert!(
        list(&state)
            .expect("list")
            .into_iter()
            .find(|plugin| plugin.name == "installed-policy")
            .expect("plugin")
            .enabled
    );
    assert!(!state
        .join("plugins/.staging")
        .read_dir()
        .expect("staging")
        .any(|_| true));
    let _ = fs::remove_dir_all(state);
}

#[test]
fn install_rejects_an_unsigned_artifact_when_a_key_is_configured() {
    let state = temp_state("install-signature");
    let source = source_plugin(&state, "1");
    let keys = state.join("plugin-keys");
    fs::create_dir_all(&keys).expect("keys");
    let keypair = Ed25519KeyPair::from_seed_unchecked(&[21_u8; 32]).expect("keypair");
    fs::write(
        keys.join("test.pub"),
        base64::engine::general_purpose::STANDARD.encode(keypair.public_key().as_ref()),
    )
    .expect("key");

    let error = install(&state, &source).expect_err("unsigned install must fail");
    assert!(format!("{error:#}").contains("signature"), "{error:#}");
    assert!(!state.join("plugins/installed-policy").exists());
    assert!(!state
        .join("plugins/.staging")
        .read_dir()
        .expect("staging")
        .any(|_| true));
    let _ = fs::remove_dir_all(state);
}

#[test]
fn logs_are_kept_per_plugin_and_tailed() {
    let state = temp_state("logs");
    record_log(&state, "installed-policy", "first line");
    record_log(&state, "installed-policy", "second line");
    let lines = tail_logs(&state, "installed-policy", 1).expect("tail");
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("second line"), "{lines:?}");
    let _ = fs::remove_dir_all(state);
}

#[test]
fn install_accepts_a_tar_gz_archive() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::Builder;

    let state = temp_state("install-archive");
    let source = source_plugin(&state, "1");
    let archive_path = state.join("source.tar.gz");
    let file = fs::File::create(&archive_path).expect("archive");
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    builder
        .append_dir_all("source-1", &source)
        .expect("append source");
    builder.finish().expect("finish archive");
    let encoder = builder.into_inner().expect("archive encoder");
    encoder.finish().expect("finish gzip");

    let installed = install(&state, &archive_path).expect("install archive");
    assert_eq!(installed.name, "installed-policy");
    assert!(state.join("plugins/installed-policy/check.sh").is_file());
    assert!(!state
        .join("plugins/.staging")
        .read_dir()
        .expect("staging")
        .any(|entry| entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .contains(".extract")));
    let _ = fs::remove_dir_all(state);
}

#[test]
fn archive_install_rejects_parent_paths() {
    use tar::{Builder, Header};

    let state = temp_state("install-archive-traversal");
    let archive_path = state.join("unsafe.tar");
    let mut builder = Builder::new(Vec::new());
    let mut header = Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o644);
    {
        let name = b"../escape";
        header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    }
    header.set_cksum();
    builder
        .append(&header, &b"x"[..])
        .expect("append unsafe entry");
    let bytes = builder.into_inner().expect("archive bytes");
    fs::write(&archive_path, bytes).expect("write archive");

    let error = install(&state, &archive_path).expect_err("unsafe archive must fail");
    assert!(format!("{error:#}").contains("unsafe"), "{error:#}");
    assert!(!state.join("escape").exists());
    let _ = fs::remove_dir_all(state);
}
