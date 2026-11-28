use std::fs;
use std::io::Write;

use crate::cli::{
    RuntimeCommands, RuntimeInstallArgs, RuntimeListArgs, RuntimePathArgs, RuntimeRemoveArgs,
    RuntimeVerifyArgs,
};

use super::*;

fn fixture(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let root =
        std::env::temp_dir().join(format!("enclave-runtime-{label}-{}", uuid::Uuid::new_v4()));
    let prefix = root.join("prefix");
    fs::create_dir_all(&root).expect("create fixture");
    let archive = root.join("enclave-test.tar.gz");
    let file = fs::File::create(&archive).expect("create archive");
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(24);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(
            &mut header,
            "enclave-linux-x86_64",
            &b"#!/bin/sh\necho runtime\n"[..],
        )
        .expect("append binary");
    let encoder = builder.into_inner().expect("finish tar");
    encoder.finish().expect("finish gzip");
    let hash = manifest::hash_file(&archive).expect("hash archive");
    fs::write(
        format!("{}.sha256", archive.display()),
        format!("{hash}  enclave-test.tar.gz\n"),
    )
    .expect("write checksum");
    (root, prefix)
}

fn prefix(prefix: &std::path::Path) -> Option<std::path::PathBuf> {
    Some(prefix.to_path_buf())
}

#[test]
fn installs_verifies_lists_and_removes_a_local_runtime() {
    let (root, prefix_path) = fixture("install");
    run(RuntimeCommands::Install(RuntimeInstallArgs {
        version: Some("1.2.3".into()),
        channel: "stable".into(),
        prefix: prefix(&prefix_path),
        from: Some(root.join("enclave-test.tar.gz")),
        force: false,
    }))
    .expect("install");
    run(RuntimeCommands::List(RuntimeListArgs {
        prefix: prefix(&prefix_path),
    }))
    .expect("list");
    run(RuntimeCommands::Verify(RuntimeVerifyArgs {
        prefix: prefix(&prefix_path),
    }))
    .expect("verify");
    run(RuntimeCommands::Path(RuntimePathArgs {
        prefix: prefix(&prefix_path),
    }))
    .expect("path");
    assert!(prefix_path.join("versions/1.2.3/enclave").is_file());
    run(RuntimeCommands::Remove(RuntimeRemoveArgs {
        version: "1.2.3".into(),
        prefix: prefix(&prefix_path),
        force: true,
    }))
    .expect("remove");
    assert!(!prefix_path.join("versions/1.2.3").exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_damaged_binary_fails_verification() {
    let (root, prefix_path) = fixture("verify");
    run(RuntimeCommands::Install(RuntimeInstallArgs {
        version: Some("1.2.3".into()),
        channel: "stable".into(),
        prefix: prefix(&prefix_path),
        from: Some(root.join("enclave-test.tar.gz")),
        force: false,
    }))
    .expect("install");
    let binary = prefix_path.join("versions/1.2.3/enclave");
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&binary)
        .expect("open installed binary");
    file.write_all(b"tamper").expect("tamper");
    assert!(run(RuntimeCommands::Verify(RuntimeVerifyArgs {
        prefix: prefix(&prefix_path),
    }))
    .is_err());
    let _ = fs::remove_dir_all(root);
}
