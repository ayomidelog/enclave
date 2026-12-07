use std::collections::BTreeMap;
use std::time::Duration;

use enclave_client::Client;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::support::{
    allow_bundle, base_tls, deny_all_bundle, exec_in, extract_address, netd_binary, raw_allow_rule,
    set_policy, Fixture, FAKE_NAME, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_crash_keeps_enforcement_and_expiry_flags() {
    if !super::super::support::root_only() {
        return;
    }
    let mut fx = Fixture::boot("netpolicy-crash");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let client = &fx.client;
        let _state = &fx.state;
        let server_ip = fx.server_ip.clone();
        let _app_ip = fx.app_ip.clone();
        let _app_pid = fx.app_pid;
        let socket_dir = &fx.socket_dir;
        fx.ensure_filed();
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Sni,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: base_tls(),
                    }
                })),
            )
            .expect("set server policy");
        let netd = netd_binary();
        // A daemon crash keeps enforcement: runtimes survive with their
        // kernel state, the orphaned netd exits on EOF, and boot repushes
        // every live document before serving.
        fx.daemon.kill();
        let freed = std::time::Instant::now();
        while freed.elapsed() < Duration::from_secs(10) {
            let output = std::process::Command::new("ss")
                .args(["-ulnH"])
                .output()
                .expect("ss");
            if !String::from_utf8_lossy(&output.stdout).contains("10.200.0.2:53") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        fx.daemon
            .start_with_env(&[("ENCLAVE_NETD_BIN", netd.as_str())], &[]);
        let client = Client::new(socket_dir.join("manager.sock"));
        // The profile bundle is still filed's policy across the
        // restart, so the recovery probe uses its admitted name; the
        // repush re-expands the profile before recompiling, so the
        // deny survives the restart with the policy.
        let (after_crash, after_crash_out) =
            exec_in(&client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(
            after_crash,
            "repush must restore resolution: {after_crash_out}"
        );
        assert_eq!(extract_address(&after_crash_out), server_ip);
        let report = set_policy(&client, &deny_all_bundle());
        assert_eq!(report["generation"], 1);

        // expired rules match nothing. The temporary allow for
        // the public name lapsed before the test ran, while the live
        // control rule still admits; the effective view flags it.
        let mut expiring = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        let mut temp = raw_allow_rule("temp", &["pub.test"], &[]);
        temp.expires_at = Some("2001-01-01T00:00:00Z".to_string());
        expiring
            .layers
            .get_mut(&Layer::Workspace)
            .expect("workspace")
            .rules
            .push(temp);
        let report = set_policy(&client, &expiring);
        assert_eq!(report["generation"], 2);
        let (ok, _) = exec_in(&client, "app", &["busybox", "nslookup", "pub.test"]);
        assert!(!ok, "expired allow must not resolve");
        let (ok, out) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(ok, "live control must resolve: {out}");
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network?effective=1")
            .expect("show effective");
        assert!(
            shown["effective"]["rules"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .any(|rule| rule["id"] == "temp" && rule["expired"] == true),
            "effective view must flag the lapse: {shown}"
        );
    }));
    fx.teardown(result);
}
