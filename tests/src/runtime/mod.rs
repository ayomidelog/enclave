use std::fs;
use std::io::Write;

use base64::Engine;
use blake2::{Blake2b512, Digest};
use ring::signature::{Ed25519KeyPair, KeyPair};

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

fn write_trust_key(prefix_path: &std::path::Path) -> (Ed25519KeyPair, [u8; 8]) {
    let trust = prefix_path.join("trust");
    fs::create_dir_all(&trust).expect("trust directory");
    let keypair = Ed25519KeyPair::from_seed_unchecked(&[17_u8; 32]).expect("keypair");
    let key_id = [17_u8; 8];
    let mut raw = b"Ed".to_vec();
    raw.extend_from_slice(&key_id);
    raw.extend_from_slice(keypair.public_key().as_ref());
    fs::write(
        trust.join("release.pub"),
        format!(
            "untrusted comment: test key\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        ),
    )
    .expect("trust key");
    (keypair, key_id)
}

fn sign_archive(archive: &std::path::Path, keypair: &Ed25519KeyPair, key_id: &[u8; 8]) {
    let bytes = fs::read(archive).expect("archive bytes");
    let digest = Blake2b512::digest(&bytes);
    let signature = keypair.sign(&digest);
    let trusted = "timestamp:1\ttest archive";
    let mut global_message = signature.as_ref().to_vec();
    global_message.extend_from_slice(trusted.as_bytes());
    let global = keypair.sign(&global_message);
    let mut first = b"ED".to_vec();
    first.extend_from_slice(key_id);
    first.extend_from_slice(signature.as_ref());
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    fs::write(
        format!("{}.minisig", archive.display()),
        format!(
            "untrusted comment: test signature\n{}\ntrusted comment: {}\n{}\n",
            encode(&first),
            trusted,
            encode(global.as_ref())
        ),
    )
    .expect("signature");
}

#[test]
fn installs_unsigned_local_runtimes_and_verifies_sibling_signatures() {
    let (signed_root, prefix_path) = fixture("signed");
    let archive = signed_root.join("enclave-test.tar.gz");
    let (keypair, key_id) = write_trust_key(&prefix_path);
    sign_archive(&archive, &keypair, &key_id);
    run(RuntimeCommands::Install(RuntimeInstallArgs {
        version: Some("2.0.0".into()),
        channel: "stable".into(),
        prefix: prefix(&prefix_path),
        from: Some(archive),
        force: false,
    }))
    .expect("signed install");
    assert!(prefix_path.join("versions/2.0.0/enclave").is_file());

    // A local file is an explicit operator action: without a sibling signature
    // it installs hash-only even when a trust key is pinned.
    let (root, prefix_path) = fixture("missing-signature");
    let archive = root.join("enclave-test.tar.gz");
    write_trust_key(&prefix_path);
    run(RuntimeCommands::Install(RuntimeInstallArgs {
        version: Some("1.2.3".into()),
        channel: "stable".into(),
        prefix: prefix(&prefix_path),
        from: Some(archive.clone()),
        force: false,
    }))
    .expect("unsigned local install stays hash-only");
    assert!(prefix_path.join("versions/1.2.3/enclave").is_file());

    // ...but a sibling signature from another key is verified and refused.
    let other = Ed25519KeyPair::from_seed_unchecked(&[23_u8; 32]).expect("other keypair");
    sign_archive(&archive, &other, &[23_u8; 8]);
    let error = run(RuntimeCommands::Install(RuntimeInstallArgs {
        version: Some("1.2.4".into()),
        channel: "stable".into(),
        prefix: prefix(&prefix_path),
        from: Some(archive),
        force: false,
    }))
    .expect_err("wrong-key signature must fail");
    assert!(format!("{error:#}").contains("not valid"), "{error:#}");
    assert!(!prefix_path.join("versions/1.2.4").exists());
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(signed_root);
}

#[test]
fn archive_name_matches_the_host_architecture() {
    let name = crate::runtime::download::archive_name().expect("supported arch");
    assert_eq!(
        name,
        format!("enclave-linux-{}.tar.gz", std::env::consts::ARCH)
    );
}
