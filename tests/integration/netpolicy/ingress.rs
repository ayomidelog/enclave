use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use enclave_netpolicy::policy::RawIngressPolicy;
use serde_json::json;

use super::super::support::{deny_all_bundle_with_ingress, exec_in, set_policy, Fixture};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_ingress_publishes_and_denies() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-ingress");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Ingress: a service in the workspace, published on loopback. The
        // empty ingress section admits the proxy connection...
        let (made, made_out) = exec_in(
            client,
            "app",
            &[
                "sh",
                "-c",
                "mkdir -p /tmp && echo hello-ingress > /tmp/index.html",
            ],
        );
        assert!(made, "index must write: {made_out}");
        // A `&` child dies with its exec session, so the server runs as
        // a background job instead; `-f` keeps it in the foreground for
        // the job supervisor.
        let job: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/exec",
                Some(&json!({
                    "argv": ["busybox", "httpd", "-f", "-p", "18080", "-h", "/tmp"],
                    "background": true,
                })),
            )
            .expect("launch httpd");
        assert!(
            job["job_id"].is_string(),
            "httpd must launch as a job: {job}"
        );
        let (up, up_out) = exec_in(
            client,
            "app",
            &[
                "sh",
                "-c",
                "sleep 0.5; busybox wget -q -O - http://127.0.0.1:18080/",
            ],
        );
        assert!(
            up && up_out.contains("hello-ingress"),
            "httpd must serve locally: {up_out}"
        );
        client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/ports",
                Some(&json!({ "spec": "127.0.0.1:18081:18080/tcp" })),
            )
            .expect("publish");
        let mut served = String::new();
        let mut attempt = 0;
        while served.is_empty() && attempt < 20 {
            attempt += 1;
            std::thread::sleep(Duration::from_millis(250));
            if let Ok(mut stream) = TcpStream::connect("127.0.0.1:18081") {
                let _ = stream.write_all(b"GET / HTTP/1.0\r\n\r\n");
                let _ = stream.read_to_string(&mut served);
            }
        }
        assert!(
            served.contains("hello-ingress"),
            "published service must answer through the proxy"
        );

        // ...a deny_from naming loopback cuts it at the proxy, counted...
        let report = set_policy(
            client,
            &deny_all_bundle_with_ingress(RawIngressPolicy {
                allow_from: Vec::new(),
                deny_from: vec!["127.0.0.1/32".to_string()],
                publish: Vec::new(),
            }),
        );
        assert_eq!(report["generation"], 1);
        let mut denied = String::new();
        if let Ok(mut stream) = TcpStream::connect("127.0.0.1:18081") {
            let _ = stream.write_all(b"GET / HTTP/1.0\r\n\r\n");
            let _ = stream.read_to_string(&mut denied);
        }
        assert!(
            denied.is_empty(),
            "denied peer must get no bytes: {denied:?}"
        );
        let summary: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary");
        assert!(
            summary["counters"]["ingress_denied"].as_u64().unwrap_or(0) >= 1,
            "denied ingress must count: {summary}"
        );

        // ...and direct arrivals at the workspace IP die in the netns.
        let direct = TcpStream::connect_timeout(
            &format!("{app_ip}:18080").parse().expect("socket addr"),
            Duration::from_secs(2),
        );
        assert!(direct.is_err(), "direct ingress must drop, not answer");
    }));
    fx.teardown(result);
}
