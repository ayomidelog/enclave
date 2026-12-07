use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_reads_and_writes_files() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-reads_and_writes_files");
    ensure_app(&client);
    client
        .write_file("api-test", "app", "/home/api.txt", b"hello file api", true)
        .expect("write file");
    assert_eq!(
        client
            .read_file("api-test", "app", "/home/api.txt")
            .expect("read file"),
        b"hello file api"
    );
    let too_large = client.request(
        Method::Put,
        "/v1/sandboxes/api-test/workspaces/app/files?path=/home/too-large.txt&max_bytes=4",
        Some(&json!({ "data": "too large" })),
        None,
    );
    assert_eq!(
        too_large
            .expect_err("max_bytes should reject the write")
            .code(),
        Some(ErrorCode::PayloadTooLarge)
    );
    assert!(
        client
            .read_file("api-test", "app", "/home/too-large.txt")
            .is_err(),
        "a rejected write must not create the file"
    );

    let listing = client
        .list_files("api-test", "app", "/home", false)
        .expect("list files");
    assert!(listing
        .as_array()
        .expect("entries")
        .iter()
        .any(|entry| entry["name"] == "api.txt"));

    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-lc",
                    "mkdir -p /home/archive && printf archived > /home/archive/file.txt"
                ],
                "cwd": "/home"
            })),
        )
        .expect("create archive directory");
    let archive = client
        .get_bytes("/v1/sandboxes/api-test/workspaces/app/files?path=/home/archive&archive=tar")
        .expect("directory archive");
    assert!(archive.windows(8).any(|window| window == b"file.txt"));
    assert!(archive.windows(8).any(|window| window == b"archived"));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_copies_host_paths() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-copies_host_paths");
    ensure_app(&client);
    client
        .write_file("api-test", "app", "/home/overwrite.txt", b"before", true)
        .expect("write overwrite target");
    let source = state.join("cp-overwrite-source.txt");
    std::fs::write(&source, b"after").expect("host overwrite source");
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/cp",
            Some(&json!({
                "src": source.to_string_lossy(),
                "dst": "/home/overwrite.txt",
                "direction": "host_to_workspace",
                "overwrite": true
            })),
        )
        .expect("overwrite copy");
    assert_eq!(
        client
            .read_file("api-test", "app", "/home/overwrite.txt")
            .expect("overwritten file"),
        b"after"
    );

    let mode_source = state.join("cp-mode-source.txt");
    std::fs::write(&mode_source, b"mode").expect("host mode source");
    std::fs::set_permissions(&mode_source, std::fs::Permissions::from_mode(0o600))
        .expect("host mode source permissions");
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/cp",
            Some(&json!({
                "src": mode_source.to_string_lossy(),
                "dst": "/home/default-mode.txt",
                "direction": "host_to_workspace",
                "preserve_mode": false
            })),
        )
        .expect("copy with default mode");
    let listing = client
        .list_files("api-test", "app", "/home", false)
        .expect("list default mode file");
    let copied = listing
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["name"] == "default-mode.txt")
        .expect("copied file entry");
    assert_eq!(copied["mode"].as_u64().expect("mode") & 0o777, 0o644);

    let directory_source = state.join("cp-directory-source");
    std::fs::create_dir_all(&directory_source).expect("host directory source");
    std::fs::write(directory_source.join("file.txt"), b"nested").expect("nested file");
    let not_recursive = client.post(
        "/v1/sandboxes/api-test/workspaces/app/cp",
        Some(&json!({
            "src": directory_source.to_string_lossy(),
            "dst": "/home/not-recursive",
            "direction": "host_to_workspace",
            "recursive": false
        })),
    );
    assert_eq!(
        not_recursive
            .expect_err("directory copy without recursive should fail")
            .code(),
        Some(ErrorCode::InvalidArgument)
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
