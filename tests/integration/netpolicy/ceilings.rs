use std::collections::BTreeMap;
use std::time::Duration;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawCeiling, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel};
use serde_json::json;

use super::super::support::{
    base_tls, exec_in, extract_address, raw_allow_rule, Fixture, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_ceilings_bound_governance() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-ceilings");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        client
            .post(
                "/v1/network/lists",
                Some(&json!({"name": "e2e-ok", "format": "plain", "text": "good.test\n"})),
            )
            .expect("create allow list");
        let mut list_layers = BTreeMap::new();
        list_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: vec![enclave_netpolicy::policy::RawListReference {
                    reference: "e2e-ok@1".to_string(),
                    action: Action::Allow,
                    exceptions: Vec::new(),
                    categories: Vec::new(),
                }],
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
                        layers: list_layers,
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
            .expect("set list policy");
        // ceilings bound governance. Static allows must fit the
        // ceiling at compile time, while list grants (unverifiable
        // statically) re-check at runtime: good.test leaves the
        // ceiling and denies even though its list allows.
        let ceiling_doc = |domains: Vec<String>| RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: Some(RawCeiling {
                domains,
                cidrs: vec!["10.200.0.0/24".to_string()],
            }),
            ingress: RawIngressPolicy::default(),
        };
        let set: serde_json::Value = client
            .put(
                "/v1/network/layers/system",
                Some(&json!({ "layer": ceiling_doc(vec!["server.test".to_string()]) })),
            )
            .expect("set ceiling");
        assert_eq!(set["generation"], 1);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(ok, "within-ceiling must resolve: {out}");
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(!ok, "ceiling must deny outside list grants");
        let capped: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T2"
                            && entry["verdict"] == "deny"
                            && entry["reason"] == "ceiling"
                            && entry["rule_id"] == "ceiling:system"
                            && entry["layer"] == "system"
                            && entry["name"] == "good.test"
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(!capped.is_empty(), "ceiling deny must log: {capped:?}");
        client
            .delete("/v1/network/layers/system")
            .expect("clear ceiling");
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(ok, "clearing must restore resolution: {out}");
        assert_eq!(extract_address(&out), "8.8.8.8");
    }));
    fx.teardown(result);
}
