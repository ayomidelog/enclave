use super::*;

#[test]
fn binary_resolution_prefers_the_explicit_override() {
    let dir = temp_dir("binary");
    let fake = dir.join("fake-netd");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake");
    let previous = std::env::var_os(NETD_BINARY_ENV);
    std::env::set_var(NETD_BINARY_ENV, &fake);
    let resolved = netd_binary();
    match previous {
        Some(value) => std::env::set_var(NETD_BINARY_ENV, value),
        None => std::env::remove_var(NETD_BINARY_ENV),
    }
    assert_eq!(resolved, fake);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_rejects_a_missing_binary_without_spawning() {
    let dir = temp_dir("missing");
    let control = dir.join("control.sock");
    let error = ensure_running_with(
        &dir,
        NetdOptions {
            binary: dir.join("no-such-netd"),
            listen: "127.0.0.1:0".parse().unwrap(),
            upstreams: vec!["127.0.0.1:53".parse().unwrap()],
            control: control.clone(),
        },
    )
    .expect_err("missing binary must fail fast");
    assert!(format!("{error:#}").contains("not found"));
    assert!(
        !control.exists(),
        "no supervisor may start when the binary is missing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
