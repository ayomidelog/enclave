use std::time::Duration;

use enclave_netpolicy::policy::{DnsPolicy, OnDeny, RawIngressPolicy, RawLayerDocument, TlsPolicy};
use serde_json::json;

use super::super::support::{
    base_tls, client_hello_bytes, exec_in, extract_address, live_ruleset, pipe_hold, pipe_to,
    raw_deny_rule, sni_bundle, t3_records, EchoServer, Fixture, IdleStub, MiniRedirect,
    FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_t3_splices_governs_and_filters() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-t3");
    let client = &fx.client;
    let state = &fx.state;
    let server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // T3: an SNI policy on `filed`, with the gateway echoing 80/443.
        // Allowed names splice (their bytes round-trip); denied names,
        // ECH, unknown bytes, and uncovered missing SNI close with T3
        // records.
        let _echo = EchoServer::start(&[80, 443]);
        let report: serde_json::Value = client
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
        assert_eq!(report["generation"], 2);
        for (name, want) in [
            ("tls.test", "10.200.0.1"),
            ("server.test", server_ip.as_str()),
        ] {
            let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", name]);
            assert!(ok, "{name} must resolve: {out}");
            assert_eq!(extract_address(&out), want);
        }
        // system governance overrides workspace allows. A system
        // deny for an allowed name refuses with system attribution;
        // clearing restores the workspace verdict. Layer writes bump
        // no workspace generation.
        let sys_doc = RawLayerDocument {
            default: None,
            rules: vec![raw_deny_rule("sys-deny", &["server.test"])],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        };
        let set: serde_json::Value = client
            .put(
                "/v1/network/layers/system",
                Some(&json!({ "layer": sys_doc })),
            )
            .expect("set system layer");
        assert_eq!(set["generation"], 1);
        let shown: serde_json::Value = client
            .get("/v1/network/layers/system")
            .expect("show system layer");
        assert_eq!(shown["generation"], 1);
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(!ok, "system deny must govern the workspace allow");
        let governed: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T2"
                            && entry["verdict"] == "deny"
                            && entry["rule_id"] == "sys-deny"
                            && entry["layer"] == "system"
                            && entry["name"] == "server.test"
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(
            !governed.is_empty(),
            "system deny must attribute: {governed:?}"
        );
        let cleared: serde_json::Value = client
            .delete("/v1/network/layers/system")
            .expect("clear system layer");
        assert_eq!(cleared["cleared"], true);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(ok, "clearing must restore resolution: {out}");
        assert_eq!(extract_address(&out), server_ip);
        // Governance re-applies destroy and re-render the ruleset, so
        // re-seed the phase's pins before its probes run.
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "tls.test"]);
        assert!(ok, "re-seed must resolve: {out}");
        assert_eq!(extract_address(&out), "10.200.0.1");
        // live forwarder counters read from the running netd.
        let stats: serde_json::Value = client.get("/v1/network/stats").expect("show stats");
        assert_eq!(stats["running"], true);
        assert!(
            stats["stats"]["queries"].as_u64().unwrap_or(0) > 0,
            "queries must count live traffic: {stats}"
        );
        // Allowed SNI splices: the hello round-trips through the proxy.
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(
            back.contains("tls.test"),
            "spliced hello must echo: {back:?}"
        );
        // Denied SNI closes with nothing.
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("evil.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(!back.contains("evil"), "denied SNI must close: {back:?}");
        // HTTP Host allows and 403s.
        let get = |host: &str| format!("GET /index.html HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let back = pipe_to(
            client,
            "filed",
            get("tls.test").as_bytes(),
            "10.200.0.1",
            80,
        );
        assert!(
            back.contains("tls.test"),
            "allowed Host must echo: {back:?}"
        );
        let back = pipe_to(
            client,
            "filed",
            get("evil.test").as_bytes(),
            "10.200.0.1",
            80,
        );
        assert!(
            back.contains("403 Forbidden"),
            "denied Host must 403: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "block page must render: {back:?}"
        );
        // ECH blocks by default; unknown bytes reset.
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("tls.test"), true),
            "10.200.0.1",
            443,
        );
        assert!(!back.contains("tls.test"), "ECH must block: {back:?}");
        let back = pipe_to(client, "filed", b"SSH-2.0-probe\r\n", "10.200.0.1", 443);
        assert!(back.is_empty(), "unknown bytes must reset: {back:?}");
        // Missing SNI splices on static cover (/32) and denies off it.
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(None, false),
            "10.200.0.1",
            443,
        );
        assert!(!back.is_empty(), "static-covered no-SNI must splice");
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(None, false),
            server_ip.as_str(),
            443,
        );
        assert!(back.is_empty(), "uncovered no-SNI must close: {back:?}");
        // CONNECT to the transparent path is rejected, not tunneled.
        let back = pipe_to(
            client,
            "filed",
            b"CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test\r\n\r\n",
            "10.200.0.1",
            443,
        );
        assert!(back.is_empty(), "transparent CONNECT must reset: {back:?}");
        // Explicit mode on direct dials: CONNECT tunnels after 200 with
        // pipelined bytes forwarded, denied names 403, absolute-form
        // GET flows whole.
        let back = pipe_to(
            client,
            "filed",
            b"CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test\r\n\r\nPING",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("200 Connection Established"),
            "explicit CONNECT must 200: {back:?}"
        );
        assert!(back.contains("PING"), "tunnel must echo: {back:?}");
        let back = pipe_to(
            client,
            "filed",
            b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("403 Forbidden"),
            "explicit CONNECT deny must 403: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "explicit deny must render the block page: {back:?}"
        );
        let back = pipe_to(
            client,
            "filed",
            b"GET http://tls.test/ HTTP/1.1\r\nHost: tls.test\r\n\r\n",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("http://tls.test/"),
            "absolute-form GET must flow whole: {back:?}"
        );
        // Explicit mode injects the proxy variables into execs.
        let (_, proxy_env) = exec_in(client, "filed", &["sh", "-c", "echo $HTTP_PROXY"]);
        assert!(
            proxy_env.contains("http://127.0.0.1:8443"),
            "HTTP_PROXY must inject: {proxy_env:?}"
        );
        // Default sinkhole: denied names resolve to the proxy-served
        // address, and HTTP there lands on the deny path's block page.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            on_deny: OnDeny::Sinkhole,
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set sinkhole policy");
        assert_eq!(report["generation"], 3);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(ok, "sinkholed name must resolve: {out}");
        assert_eq!(extract_address(&out), "192.0.2.1");
        let back = pipe_to(
            client,
            "filed",
            b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "192.0.2.1",
            80,
        );
        assert!(
            back.contains("403 Forbidden"),
            "sinkhole HTTP must serve the block page: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "sinkhole page must render: {back:?}"
        );
        // B15: every redirect hop evaluates fresh. Hop one (allowed)
        // 302s to a denied name; hop two denies at T3, both through
        // the injected proxy and direct via the sinkhole. Scoped: the
        // owned-sinkhole phase below expects .2:80 unserved.
        {
            let _redirect = MiniRedirect::start("10.200.0.2", 80, "http://evil.test/");
            let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "redirect.test"]);
            assert!(ok, "redirect name must resolve: {out}");
            for prefix in [
                "",
                "env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy ",
            ] {
                let (ok, out) = exec_in(
                    client,
                    "filed",
                    &[
                        "sh",
                        "-c",
                        &format!("{prefix}busybox wget -O- -T 5 http://redirect.test/"),
                    ],
                );
                assert!(!ok, "redirect to denied host must fail: {out}");
                assert!(
                    out.contains("403"),
                    "hop two must die at the block page: {out}"
                );
            }
        }
        // Operator-owned sinkhole: reachable on web ports (fast refuse
        // from the unserved address, not a drop and not a redirect).
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            on_deny: OnDeny::Sinkhole,
                            sinkhole_address: Some("10.200.0.2".parse::<std::net::IpAddr>().unwrap()),
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set owned-sinkhole policy");
        assert_eq!(report["generation"], 4);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(ok, "owned sinkhole must resolve: {out}");
        assert_eq!(extract_address(&out), "10.200.0.2");
        let back = pipe_to(
            client,
            "filed",
            b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "10.200.0.2",
            80,
        );
        assert!(
            back.contains("Connection refused")
                && !back.contains("timed out")
                && !back.contains("403"),
            "owned sinkhole must refuse fast, unredirected: {back:?}"
        );
        // Idle timeout fires live: a splice to a silent upstream on a
        // configured TLS port ends at the knob, not at the nc timeout,
        // and still records its allow.
        let _idle = IdleStub::start(8444);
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
                            tls_ports: vec![8444],
                            idle_timeout_secs: Some(1),
                            ..base_tls()
                        },
                    )
                })),
            )
            .expect("set idle policy");
        assert_eq!(report["generation"], 5);
        // The push replaces the ruleset (fresh sets), so re-grant.
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "tls.test"]);
        assert!(ok, "tls.test must resolve: {out}");
        let allows_before = t3_records(state)
            .iter()
            .filter(|entry| entry["verdict"] == "allow")
            .count();
        let started = std::time::Instant::now();
        let back = pipe_to(
            client,
            "filed",
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            8444,
        );
        let waited = started.elapsed();
        assert!(
            back.is_empty() && !back.contains("timed out"),
            "idle splice must end silently: {back:?}"
        );
        assert!(
            waited >= Duration::from_millis(800),
            "idle close must wait out the knob: {waited:?}"
        );
        let allows_after = t3_records(state)
            .iter()
            .filter(|entry| entry["verdict"] == "allow")
            .count();
        assert_eq!(
            allows_after,
            allows_before + 1,
            "idled splice must still record its allow"
        );
        // B11: QUIC stays dropped even to statically covered hosts.
        // BusyBox nc has no UDP mode here, so prove the live order
        // instead: the kernel drop sits above every portless accept,
        // and drop semantics are the kernel's own.
        let ruleset = live_ruleset(state, "filed");
        let drop = ruleset
            .find("udp dport 443")
            .expect("live QUIC drop must exist");
        let window_end = (drop + 120).min(ruleset.len());
        assert!(
            ruleset[drop..window_end].contains("drop"),
            "UDP 443 rule must drop: {ruleset}"
        );
        let portless = ruleset
            .find("ip daddr @static_allow")
            .expect("live static accept must exist");
        assert!(
            drop < portless,
            "QUIC drop must precede portless accepts: {ruleset}"
        );
        // B13: ambiguous headers close instead of splicing.
        let back = pipe_to(
            client,
            "filed",
            b"GET / HTTP/1.1\r\nHost: tls.test\r\nHost: evil.test\r\n\r\n",
            "10.200.0.1",
            80,
        );
        assert!(back.is_empty(), "duplicate Host must close: {back:?}");
        // B12: a slow drip waits out the handshake deadline, then closes.
        let started = std::time::Instant::now();
        let back = pipe_hold(client, "filed", b"GET ", 12, 13, "10.200.0.1", 443);
        assert!(
            back.is_empty() && !back.contains("timed out"),
            "slow drip must close silently: {back:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_secs(9),
            "drip must wait out the deadline: {:?}",
            started.elapsed()
        );
        let records = t3_records(state);
        assert!(
            records
                .iter()
                .any(|entry| entry["name"] == "tls.test" && entry["verdict"] == "allow"),
            "T3 allow must log: {records:?}"
        );
        assert!(
            records
                .iter()
                .any(|entry| entry["name"] == "evil.test" && entry["verdict"] == "deny"),
            "T3 deny must log: {records:?}"
        );
        assert!(
            records.iter().any(|entry| entry["method"] == "CONNECT"
                && entry["name"] == "tls.test"
                && entry["verdict"] == "allow"),
            "explicit CONNECT allow must log: {records:?}"
        );
        // B7: one shared IP, split by SNI.
        assert!(
            records.iter().any(|entry| entry["dst_ip"] == "10.200.0.1"
                && entry["name"] == "tls.test"
                && entry["verdict"] == "allow")
                && records.iter().any(|entry| entry["dst_ip"] == "10.200.0.1"
                    && entry["name"] == "evil.test"
                    && entry["verdict"] == "deny"),
            "shared-IP SNI split must log: {records:?}"
        );

        // Splice latency smoke: five sequential hello round-trips must
        // average well under a half second each. This guards the
        // seconds-scale dial-timeout class, not the millisecond target
        // (the perf harness measures that without spawn overhead).
        let started = std::time::Instant::now();
        for _ in 0..5 {
            let back = pipe_to(
                client,
                "filed",
                &client_hello_bytes(Some("tls.test"), false),
                "10.200.0.1",
                443,
            );
            assert!(back.contains("tls.test"), "smoke splice must echo");
        }
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "splice smoke too slow: {:?}",
            started.elapsed()
        );
    }));
    fx.teardown(result);
}
