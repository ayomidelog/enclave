use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::support::{
    base_tls, exec_in, raw_allow_rule, raw_deny_rule, Fixture, FAKE_UPSTREAM,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_cname_cloaking_fails_closed() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-cloak");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // B6: CNAME cloaking fails closed. The first-party name is
        // allowed but its chain ends at a denied tracker, so the whole
        // resolution denies. The server rule stays so crash recovery
        // below still resolves.
        let mut cloak_layers = BTreeMap::new();
        cloak_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("cloaked", &["cloaked.test"], &[]),
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    raw_deny_rule("no-track", &["tracker.test"]),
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
                        layers: cloak_layers,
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
            .expect("set cloak policy");
        assert_eq!(report["generation"], 2);
        let (ok, out) = exec_in(client, "filed", &["busybox", "nslookup", "cloaked.test"]);
        assert!(!ok, "cloaked name must not resolve: {out}");
    }));
    fx.teardown(result);
}
