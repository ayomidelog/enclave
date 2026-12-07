use serde_json::json;

use super::super::support::{
    deny_all_bundle, exec_in, extract_address, set_policy, Fixture, FAKE_NAME,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_rule_surgery_bypass_and_custom_resolver() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-surgery");
    let client = &fx.client;
    let _state = &fx.state;
    let server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        set_policy(client, &deny_all_bundle());
        // Rule surgery: adding the name back re-admits it live...
        let report: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/network/rules",
                Some(&json!({
                    "rule": {
                        "id": "e2e-allow",
                        "action": "allow",
                        "domains": [FAKE_NAME],
                        "cidrs": ["10.200.0.0/24"],
                    },
                })),
            )
            .expect("add rule");
        assert_eq!(report["generation"], 2);
        let (readmitted, output) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(readmitted, "added rule must re-admit: {output}");
        // B2: an explicit resolver is redirected like any port-53 target:
        // the answer comes from the fake (via netd), which 8.8.8.8 would
        // never give for this name.
        let (via_custom, via_custom_out) = exec_in(
            client,
            "app",
            &["busybox", "nslookup", FAKE_NAME, "8.8.8.8"],
        );
        assert!(
            via_custom,
            "redirected resolver must answer: {via_custom_out}"
        );
        assert_eq!(extract_address(&via_custom_out), server_ip);

        // ...the show path exposes stored, effective, and report views...
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network?effective=1&report=1")
            .expect("show full");
        assert_eq!(shown["policy"]["generation"], 2);
        assert!(
            shown["policy"]["rules"]
                .as_array()
                .is_some_and(|rules| { rules.iter().any(|rule| rule["id"] == "e2e-allow") }),
            "stored rules must list the addition: {shown}"
        );
        assert!(
            shown["policy"]["tls"].is_object(),
            "stored tls policy must surface: {shown}"
        );
        assert!(
            shown["effective"]["rules"]
                .as_array()
                .is_some_and(|rules| { rules.iter().any(|rule| rule["id"] == "e2e-allow") }),
            "effective rules must list the addition: {shown}"
        );
        assert!(
            shown["report"]["digest"].is_string(),
            "report must carry a digest: {shown}"
        );

        // ...removing it denies again...
        let report: serde_json::Value = client
            .delete("/v1/sandboxes/netpol/workspaces/app/network/rules/e2e-allow")
            .expect("remove rule");
        assert_eq!(report["generation"], 3);
        let (denied_ok, _) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!denied_ok, "removed rule must deny");

        // B1/B3/B4 under default-deny: hardcoded IPs, DoT, and DoH-shaped
        // destinations all die at T1 with nothing inserted, and the
        // denied-packet counter observes the drops.
        let before: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary before");
        for (host, port, what) in [
            ("8.8.8.8", "443", "hardcoded IP"),
            ("1.1.1.1", "853", "DoT"),
            ("1.1.1.1", "443", "DoH-shaped"),
        ] {
            let cmd = format!("echo | busybox nc -w 2 {host} {port}");
            let (reached, _) = exec_in(client, "app", &["sh", "-c", cmd.as_str()]);
            assert!(!reached, "{what} must not connect: {host}:{port}");
        }
        let after: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary after");
        let denied_before = before["counters"]["denied_packets"].as_u64().unwrap_or(0);
        let denied_after = after["counters"]["denied_packets"].as_u64().unwrap_or(0);
        assert!(
            denied_after > denied_before,
            "T1 must count the drops: {denied_before} -> {denied_after}"
        );
        // B2 negative: the explicit resolver is redirected and collapses
        // like the default path.
        let (custom_denied, _) = exec_in(
            client,
            "app",
            &["busybox", "nslookup", "evil.invalid", "8.8.8.8"],
        );
        assert!(!custom_denied, "redirected denial must fail");
    }));
    fx.teardown(result);
}
