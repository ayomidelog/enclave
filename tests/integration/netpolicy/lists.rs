use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel};
use serde_json::json;

use super::super::support::{
    base_tls, exec_in, extract_address, raw_allow_rule, Fixture, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_lists_enforce_and_log() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-lists");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // lists enforce end to end. A deny list blocks its name
        // at T2; an allow list admits (and grants) its name. The
        // server rule stays so crash recovery below still resolves.
        let block: serde_json::Value = client
            .post(
                "/v1/network/lists",
                Some(&json!({"name": "e2e-block", "format": "plain", "text": "evil.test\n"})),
            )
            .expect("create block list");
        assert_eq!(block["version"], "1");
        let allow: serde_json::Value = client
            .post(
                "/v1/network/lists",
                Some(&json!({"name": "e2e-ok", "format": "plain", "text": "good.test\n"})),
            )
            .expect("create allow list");
        assert_eq!(allow["version"], "1");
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
                lists: vec![
                    enclave_netpolicy::policy::RawListReference {
                        reference: "e2e-block@1".to_string(),
                        action: Action::Deny,
                        exceptions: Vec::new(),
                        categories: Vec::new(),
                    },
                    enclave_netpolicy::policy::RawListReference {
                        reference: "e2e-ok@1".to_string(),
                        action: Action::Allow,
                        exceptions: Vec::new(),
                        categories: Vec::new(),
                    },
                ],
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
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
        assert_eq!(report["generation"], 2);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(!ok, "listed name must not resolve: {out}");
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(ok, "allow-listed name must resolve: {out}");
        assert_eq!(extract_address(&out), "8.8.8.8");
        let decisions = std::fs::read_to_string(state.join("network").join("decisions.log"))
            .expect("read decision log");
        let t2: Vec<serde_json::Value> = decisions
            .lines()
            .filter_map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).ok()?;
                (entry["tier"] == "T2").then_some(entry)
            })
            .collect();
        assert!(
            t2.iter().any(|entry| entry["name"] == "evil.test"
                && entry["verdict"] == "deny"
                && entry["reason"] == "list"),
            "list deny must log: {t2:?}"
        );
        assert!(
            t2.iter().any(|entry| entry["name"] == "good.test"
                && entry["verdict"] == "allow"
                && entry["reason"] == "list"),
            "list allow must log: {t2:?}"
        );
    }));
    fx.teardown(result);
}
