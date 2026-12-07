use serde_json::json;

use super::super::support::{
    allow_bundle, exec_in, extract_address, workspace_dir_in_state, Fixture, FAKE_NAME,
    FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_create_with_policy_and_resolv_redirect() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-create");
    let client = &fx.client;
    let state = &fx.state;
    let server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Creation with a policy stores the document and the start hook
        // enforces it from birth: no set call involved.
        let bundle = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        client
            .post(
                "/v1/sandboxes/netpol/workspaces",
                Some(&json!({ "name": "filed", "network": bundle })),
            )
            .expect("create with policy");
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(workspace_dir_in_state(state, "filed").join("netpolicy.json"))
                .expect("read created doc"),
        )
        .expect("parse created doc");
        assert_eq!(doc["generation"], 1);
        let (born_ok, born_out) = exec_in(client, "filed", &["busybox", "nslookup", FAKE_NAME]);
        assert!(born_ok, "created-with policy must enforce: {born_out}");
        let (born_denied, _) = exec_in(client, "filed", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!born_denied, "created-with default must deny");

        // B20: rewriting resolv.conf changes nothing; port 53 reaches
        // netd regardless of target, and only the fake knows this name.
        let (rewrote, resolv) = exec_in(
            client,
            "filed",
            &[
                "sh",
                "-c",
                "echo nameserver 8.8.8.8 > /etc/resolv.conf && cat /etc/resolv.conf",
            ],
        );
        assert!(
            rewrote && resolv.contains("8.8.8.8"),
            "resolv.conf must rewrite: {resolv}"
        );
        let (via_rewritten, via_rewritten_out) =
            exec_in(client, "filed", &["busybox", "nslookup", FAKE_NAME]);
        assert!(
            via_rewritten,
            "redirect must survive resolv.conf: {via_rewritten_out}"
        );
        assert_eq!(extract_address(&via_rewritten_out), server_ip);
    }));
    fx.teardown(result);
}
