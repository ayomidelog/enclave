use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::support::{
    base_tls, deny_all_bundle, exec_in, raw_allow_rule, set_policy, Fixture, FAKE_UPSTREAM,
    PUB_NAME,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_learn_aggregates_and_generates() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-learn");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fx.ensure_filed();
            let mut layers = BTreeMap::new();
            layers.insert(
                Layer::Workspace,
                RawLayerDocument {
                    default: Some(DefaultAction::Deny),
                    rules: vec![
                        raw_allow_rule("tls", &["tls.test"], &["10.200.0.0/24"]),
                        raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                        raw_allow_rule("static", &[], &["10.200.0.1/32"]),
                        raw_allow_rule("redirect", &["redirect.test"], &["10.200.0.0/24"]),
                        raw_allow_rule("doh", &["dns.google"], &["203.0.113.0/24"]),
                        raw_allow_rule("shroud", &["shroud.test"], &["203.0.113.0/24"]),
                    ],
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
                .expect("set filed policy");
            for name in [
                "server.test",
                "dns.google",
                "shroud.test",
                "tls.test",
                "redirect.test",
            ] {
                let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", name]);
                assert!(ok, "filed setup must resolve {name}");
            }
            set_policy(client, &deny_all_bundle());
            client
                .post(
                    "/v1/sandboxes/netpol/workspaces/app/network/mode",
                    Some(&json!({ "mode": "monitor" })),
                )
                .expect("set monitor");
            let (ok, _) = exec_in(client, "app", &["busybox", "nslookup", PUB_NAME]);
            assert!(ok, "app setup must relay in monitor");
            // learn aggregates the decision log per workspace, and
            // generates candidates from it. Filed ran enforce (allows and
            // denies); app ran monitor (would-deny).
            let learned: serde_json::Value = client
                .get("/v1/network/learn?workspace=filed&top=100")
                .expect("learn show");
            assert!(
                learned["total_names"].as_u64().unwrap_or(0) >= 5,
                "filed must have observations: {learned}"
            );
            let names = learned["names"].as_array().cloned().unwrap_or_default();
            assert!(
                names.iter().any(|entry| entry["name"] == "server.test"
                    && entry["allowed"].as_u64().unwrap_or(0) >= 1),
                "server.test must aggregate allows: {names:?}"
            );
            assert!(
                names.iter().any(|entry| entry["name"] == "dns.google"
                    && entry["hits"].as_u64().unwrap_or(0) >= 1),
                "dns.google must aggregate: {names:?}"
            );
            let generated: serde_json::Value = client
                .get("/v1/network/learn/generate?workspace=app&verdict=would_deny")
                .expect("learn generate");
            assert!(
                generated["names"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .any(|name| name == PUB_NAME),
                "monitor observations must generate: {generated}"
            );
            assert!(
                generated["text"].as_str().unwrap_or("").contains(PUB_NAME),
                "generated text must carry the name: {generated}"
            );
        }));
    fx.teardown(result);
}
