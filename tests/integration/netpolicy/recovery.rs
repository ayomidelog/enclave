use std::time::Duration;

use enclave_netpolicy::policy::DnsPolicy;
use serde_json::json;

use super::super::support::{
    base_tls, client_hello_bytes, exec_in, pipe_to, sni_bundle, Fixture, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_supervisor_repushes_after_netd_kill() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-recovery");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set sni policy");
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "tls.test"]);
        assert!(ok, "setup must resolve");
        // Killing netd fails closed (REDIRECT refuses) and the
        // supervisor repushes on respawn: resolution recovers.
        let ss = std::process::Command::new("ss")
            .args(["-ulpnH"])
            .output()
            .expect("ss");
        let netd_pid: u32 = String::from_utf8_lossy(&ss.stdout)
            .lines()
            .find(|line| line.contains("10.200.0.2:53"))
            .and_then(|line| line.split("pid=").nth(1)?.split(',').next()?.parse().ok())
            .expect("netd pid");
        std::process::Command::new("kill")
            .args(["-9", &netd_pid.to_string()])
            .output()
            .expect("kill netd");
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(
            back.contains("refused"),
            "dead proxy must refuse, not hang or splice: {back:?}"
        );
        let recovered = std::time::Instant::now();
        let ok = loop {
            let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "tls.test"]);
            if ok || recovered.elapsed() >= Duration::from_secs(20) {
                break ok;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        assert!(ok, "supervisor must repush after netd respawn");
    }));
    fx.teardown(result);
}
