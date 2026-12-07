use std::time::Duration;

use serde_json::json;

use super::super::support::{
    allow_bundle, chain_counters, chain_deny_counters, deny_all_bundle, exec_in, extract_address,
    nft_json, set_policy, Fixture, FAKE_NAME, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_dns_core_enforces_narrows_and_restarts() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-core");
    let client = &fx.client;
    let state = &fx.state;
    let server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Apply a default-deny document allowing the one name.
        let bundle = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        let report = set_policy(client, &bundle);
        assert_eq!(report["generation"], 1);
        // The platform disables v6 on the bridge and veth pair, so the
        // live probe reports no v6 egress for the namespace.
        assert_eq!(report["ipv6_egress"], false);
        assert_eq!(report["backend"], "nft");

        // The name resolves through the policy resolver to the server...
        let (ok, output) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(ok, "allowed name must resolve: {output}");
        assert_eq!(extract_address(&output), server_ip);
        // ...its address lands in the rule's T1 set with attribution...
        let listed = nft_json(
            app_pid,
            &["list", "set", "inet", "enclave_ws", "allowed_v4_0"],
        )
        .expect("rule set must exist after allow");
        let rendered = serde_json::to_string(&listed).expect("render");
        assert!(
            rendered.contains(&server_ip) && rendered.contains(FAKE_NAME),
            "insertion must land attributed: {rendered}"
        );
        // ...and unlisted names fail closed by collapse: the mixed
        // rule's CIDR is unknowable before resolution, so the name
        // decision forwards provisionally (upstream sees the query) and
        // the public answer collapses to NXDOMAIN with no T1 insert.
        let (denied_ok, denied) = exec_in(client, "app", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!denied_ok, "denied name must fail: {denied}");
        assert!(
            denied.contains("NXDOMAIN"),
            "collapse must NXDOMAIN: {denied}"
        );
        assert!(
            fx.upstream.query_count() >= 2,
            "the collapse must forward first"
        );
        let listed = nft_json(
            app_pid,
            &["list", "set", "inet", "enclave_ws", "allowed_v4_0"],
        )
        .expect("rule set must exist after collapse");
        let rendered = serde_json::to_string(&listed).expect("render");
        assert!(
            !rendered.contains("8.8.8.8"),
            "collapsed answers must not insert: {rendered}"
        );
        // Without v6 egress, AAAA answers suppress to empty NOERROR
        // instead of leaking (or inserting) v6 addresses.
        let (_, v6_out) = exec_in(
            client,
            "app",
            &["busybox", "nslookup", "-type=AAAA", FAKE_NAME],
        );
        let answer_lines = v6_out
            .lines()
            .filter(|line| line.trim_start().starts_with("Address:"))
            .count();
        assert_eq!(
            answer_lines, 1,
            "AAAA must suppress, server line only: {v6_out}"
        );
        assert!(
            !v6_out.contains("2001:db8"),
            "suppressed AAAA must not leak: {v6_out}"
        );

        // The log attributes both verdicts to the workspace and the rule.
        // Read from the shared JSONL file the daemon's ring spills: every
        // set went over HTTP, so the daemon supervises netd and ingests
        // its records here.
        let log_path = state.join("network").join("decisions.log");
        let mut entries = Vec::new();
        for line in std::fs::read_to_string(&log_path)
            .expect("read decision log")
            .lines()
        {
            if !line.trim().is_empty() {
                entries.push(serde_json::from_str::<serde_json::Value>(line).expect("log json"));
            }
        }
        assert!(
            entries.iter().any(|entry| entry["name"] == FAKE_NAME
                && entry["verdict"] == "allow"
                && entry["rule_id"] == "web"
                && entry["workspace"] == "app"),
            "allow must be logged with its rule: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry["name"] == "evil.invalid" && entry["verdict"] == "deny"),
            "deny must be logged: {entries:?}"
        );

        // T1 verdicts, read off the counters (sibling workspaces are
        // L2-isolated, so packets die at ARP after the filter accepts
        // them; the verdict is what this asserts). A SYN at the admitted
        // address must be accepted...
        let allowed_before = chain_counters(app_pid, "enclave-allow");
        exec_in(
            client,
            "app",
            &[
                "sh",
                "-c",
                &format!("echo | busybox nc -w 2 {server_ip} 8080"),
            ],
        );
        assert!(
            chain_counters(app_pid, "enclave-allow") > allowed_before,
            "admitted SYN must be accepted by T1"
        );
        // ...while one at an unadmitted address is refused fast with RST,
        // never blackholed.
        let refused_at = std::time::Instant::now();
        let (still_open, _) = exec_in(
            client,
            "app",
            &["sh", "-c", "echo | busybox nc -w 8 10.99.0.1 443"],
        );
        assert!(!still_open, "unadmitted address must refuse");
        assert!(
            refused_at.elapsed() < Duration::from_secs(5),
            "denials must reset, not drop: {:?}",
            refused_at.elapsed()
        );

        // Narrowing cuts the live flows and reports the kill. The victims
        // are the allowed nslookup's UDP flow plus the T1 probes' TCP
        // entries; unconfirmed strays may linger invisibly to the dump
        // (standard conntrack -D semantics: they carry no data and die on
        // timeout), so the count below asserts on the daemon-observed
        // kills while behavior below proves nothing still flows.
        let narrowed_at = std::time::Instant::now();
        let report = set_policy(client, &deny_all_bundle());
        assert_eq!(report["generation"], 2);
        let apply_took = narrowed_at.elapsed();
        assert!(
            report["flows_revoked"].as_u64().unwrap_or(0) >= 1,
            "narrowing must revoke live flows: {report}"
        );
        assert!(
            apply_took < Duration::from_secs(1),
            "narrowing must cut flows within 1s: {apply_took:?}"
        );
        // Retried SYNs to the revoked address now die at the reject rule:
        // nothing still flows to it.
        let denied_before = chain_deny_counters(app_pid);
        let (still_open, _) = exec_in(
            client,
            "app",
            &[
                "sh",
                "-c",
                &format!("echo | busybox nc -w 3 {server_ip} 8080"),
            ],
        );
        assert!(!still_open, "revoked address must refuse");
        assert!(
            chain_deny_counters(app_pid) > denied_before,
            "retries must hit the deny verdict"
        );
        // The flushed sets are gone with the narrowed ruleset...
        assert!(
            nft_json(
                app_pid,
                &["list", "set", "inet", "enclave_ws", "allowed_v4_0"]
            )
            .is_none(),
            "narrowing must flush the rule sets"
        );
        // ...and the name no longer resolves.
        let (denied_ok, _) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!denied_ok, "narrowed name must fail");

        // Restarting reinstalls enforcement from the stored document.
        client
            .post("/v1/sandboxes/netpol/workspaces/app/stop", Some(&json!({})))
            .expect("stop");
        client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/start",
                Some(&json!({})),
            )
            .expect("start");
        let (denied_ok, _) = exec_in(client, "app", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!denied_ok, "denials must survive a restart");
    }));
    fx.teardown(result);
}
