use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::support::{
    exec_in, raw_allow_rule, FeedOrigin, Fixture, FAKE_UPSTREAM, FEED_KEY_B64, FEED_SIG_V1, FEED_V1,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_profiles_expand_store_side() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-profiles");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        let origin = FeedOrigin::start(FEED_V1, FEED_SIG_V1);
        client
            .post(
                "/v1/network/lists",
                Some(&json!({
                    "name": "e2e-feed",
                    "format": "plain",
                    "text": "seed.test\n",
                    "feed": {
                        "url": origin.url(),
                        "format": "plain",
                        "channel": "stable",
                        "refresh_secs": 3600,
                        "minisign_key": FEED_KEY_B64,
                    },
                })),
            )
            .expect("create feed list");
        client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh feed");
        // profiles expand store-side into enforcement. An
        // unknown profile fails the write closed; the deny inside the
        // written profile blocks through the expansion.
        let profile: serde_json::Value = client
            .put(
                "/v1/network/profiles/e2e-prof",
                Some(&json!({
                    "description": "e2e profile",
                    "lists": [{"use": "e2e-feed@stable", "action": "deny"}],
                })),
            )
            .expect("write profile");
        assert_eq!(profile["lists"], 1);
        let mut prof_layers = BTreeMap::new();
        prof_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: Vec::new(),
                profiles: vec!["e2e-prof".to_string()],
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let prof_bundle = RawPolicyBundle {
            layers: prof_layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Ip,
            dns: DnsPolicy {
                upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                ..DnsPolicy::default()
            },
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        };
        let mut unknown = prof_bundle.clone();
        unknown
            .layers
            .get_mut(&Layer::Workspace)
            .expect("workspace")
            .profiles
            .push("nope".to_string());
        client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({ "policy": unknown })),
            )
            .expect_err("unknown profile must fail");
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({ "policy": prof_bundle })),
            )
            .expect("set profile policy");
        assert_eq!(report["generation"], 2);
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "profile deny must block through expansion");
    }));
    fx.teardown(result);
}
