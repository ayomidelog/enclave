use enclave_netpolicy::policy::{DnsPolicy, TlsPolicy};
use serde_json::json;

use super::super::support::{
    base_tls, client_hello_bytes, exec_in, pipe_to, sni_bundle, t3_records, Fixture, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_sni_ip_consistency_denies_spoofs() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-spoof");
    let client = &fx.client;
    let state = &fx.state;
    let server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // B8: with SNI/IP consistency on, an allowed SNI aimed at an
        // address observed only for another name is spoofed and denied.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        TlsPolicy {
                            verify_sni_ip: true,
                            ..base_tls()
                        },
                    )
                })),
            )
            .expect("set verify policy");
        assert_eq!(report["generation"], 2);
        for name in ["tls.test", "server.test"] {
            let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", name]);
            assert!(ok, "{name} must resolve: {out}");
        }
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("tls.test"), false),
            server_ip.as_str(),
            443,
        );
        assert!(back.is_empty(), "spoofed SNI must deny: {back:?}");
        let records = t3_records(state);
        assert!(
            records
                .iter()
                .any(|entry| entry["reason"] == "sni_ip_mismatch" && entry["verdict"] == "deny"),
            "mismatch must log: {records:?}"
        );
    }));
    fx.teardown(result);
}
