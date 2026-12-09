use super::*;

#[test]
fn the_unit_is_notify_ready_and_uses_the_configured_paths() {
    let unit = render_unit(&UnitConfig {
        binary: "/opt/bin/enclave".into(),
        state_dir: "/srv/enclave".into(),
        socket: "/run/enclave/manager.sock".into(),
        socket_group: Some("enclave".into()),
        stop_timeout_secs: 92,
    });
    assert!(unit.contains("Type=notify"));
    assert!(unit.contains("ExecStart=/opt/bin/enclave --socket /run/enclave/manager.sock daemon run --state-dir /srv/enclave"));
    assert!(unit.contains("--socket-group enclave"));
    assert!(unit.contains("Delegate=yes"));
    assert!(unit.contains("TimeoutStopSec=92"));
    assert!(unit.contains("WantedBy=multi-user.target"));
}

#[test]
fn the_socket_unit_matches_the_packaged_file() {
    let rendered = unit::render_socket_unit(
        std::path::Path::new("/run/enclave/manager.sock"),
        Some("enclave"),
    );
    let packaged = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packaging/enclave.socket"),
    )
    .expect("packaging/enclave.socket");
    assert_eq!(rendered, packaged);
    assert!(rendered.contains("ListenStream=/run/enclave/manager.sock"));
    assert!(rendered.contains("SocketGroup=enclave"));
    assert!(rendered.contains("WantedBy=sockets.target"));
}

#[test]
fn the_socket_unit_without_a_group_is_owner_only() {
    let rendered = unit::render_socket_unit(std::path::Path::new("/tmp/manager.sock"), None);
    assert!(rendered.contains("SocketMode=0600"));
    assert!(!rendered.contains("SocketGroup"));
}
