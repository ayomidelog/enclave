use super::*;

#[test]
fn the_unit_is_notify_ready_and_uses_the_configured_paths() {
    let unit = render_unit(&UnitConfig {
        binary: "/opt/bin/enclave".into(),
        state_dir: "/srv/enclave".into(),
        socket: "/run/enclave/manager.sock".into(),
        socket_group: Some("enclave".into()),
    });
    assert!(unit.contains("Type=notify"));
    assert!(unit.contains("ExecStart=/opt/bin/enclave --socket /run/enclave/manager.sock daemon run --state-dir /srv/enclave"));
    assert!(unit.contains("--socket-group enclave"));
    assert!(unit.contains("Delegate=yes"));
    assert!(unit.contains("TimeoutStopSec=120"));
    assert!(unit.contains("WantedBy=multi-user.target"));
}
