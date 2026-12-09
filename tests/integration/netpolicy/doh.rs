use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::support::{
    chain_counters, exec_in, extract_address, nft_json, raw_allow_rule, workspace_record, Fixture,
    FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_doh_lists_feed_and_drop() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-doh");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // built-in DoH lists feed the T1 doh sets. Static
        // networks install at apply; resolved endpoint addresses
        // (direct or CNAME-cloaked) feed dynamically; and the :443
        // drops hold even though the policy allows the names.
        let mut doh_layers = BTreeMap::new();
        doh_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("doh", &["dns.google"], &[]),
                    raw_allow_rule("shroud", &["shroud.test"], &[]),
                ],
                lists: Vec::new(),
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
                        layers: doh_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Ip,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: Default::default(),
                    }
                })),
            )
            .expect("set doh policy");
        assert_eq!(report["generation"], 2);
        let (_, filed_pid) = workspace_record(state, "filed");
        let doh_v4 = || {
            nft_json(filed_pid, &["list", "set", "inet", "enclave_ws", "doh_v4"])
                .map(|rendered| rendered.to_string())
                .unwrap_or_default()
        };
        assert!(
            doh_v4().contains("8.8.8.8"),
            "static DoH networks must install at apply"
        );
        // Allowed names still resolve: the drops only take :443.
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "dns.google"]);
        assert!(ok, "allowed DoH name must resolve: {out}");
        assert_eq!(extract_address(&out), "203.0.113.9");
        assert!(
            doh_v4().contains("203.0.113.9"),
            "resolved endpoint must feed the doh sets"
        );
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "shroud.test"]);
        assert!(ok, "allowed CNAME must resolve: {out}");
        assert!(
            doh_v4().contains("203.0.113.10"),
            "CNAME-cloaked endpoint must feed the doh sets"
        );
        // ...while :443 to a fed address drops despite the allow.
        let denied_before = chain_counters(filed_pid, "enclave-deny");
        exec_in(
            client,
            "filed",
            &["sh", "-c", "echo | busybox nc -w 3 203.0.113.9 443"],
        );
        assert!(
            chain_counters(filed_pid, "enclave-deny") > denied_before,
            "DoH :443 must drop even when the name is allowed"
        );
    }));
    fx.teardown(result);
}
