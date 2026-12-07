use serde_json::json;

use super::super::support::{
    deny_all_bundle, exec_in, extract_address, set_policy, Fixture, FAKE_NAME, PUB_ADDR, PUB_NAME,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_monitor_observes_without_denying() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-monitor");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        set_policy(client, &deny_all_bundle());
        // ...and monitor mode observes without denying policy: a public
        // name relays and logs would_deny, while the hardcoded
        // rebinding protection holds even in monitor.
        let report: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/network/mode",
                Some(&json!({ "mode": "monitor" })),
            )
            .expect("set mode");
        assert_eq!(report["generation"], 2);
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network")
            .expect("show mode");
        assert_eq!(shown["policy"]["mode"], "monitor");
        let (monitored, output) = exec_in(client, "app", &["busybox", "nslookup", PUB_NAME]);
        assert!(monitored, "monitor must relay: {output}");
        assert_eq!(extract_address(&output), PUB_ADDR);
        let (rebound, rebound_out) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(
            !rebound && rebound_out.contains("SERVFAIL"),
            "rebinding must hold in monitor: {rebound_out}"
        );
        let log_path = state.join("network").join("decisions.log");
        let logged = std::fs::read_to_string(&log_path).expect("read decision log");
        assert!(
            logged.lines().any(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
                entry["name"] == PUB_NAME && entry["verdict"] == "would_deny"
            }),
            "monitor must log would_deny: {logged}"
        );
    }));
    fx.teardown(result);
}
