use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel};
use serde_json::json;

use super::super::support::{
    base_tls, exec_in, raw_allow_rule, FeedOrigin, Fixture, FAKE_UPSTREAM, FEED_EMPTY_SIG,
    FEED_KEY_B64, FEED_SIG_V1, FEED_SIG_V2, FEED_V1, FEED_V2,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_feeds_refresh_with_trust_guards() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-feeds");
    let client = &fx.client;
    let _state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // feed-backed lists refresh through trust and guards. The
        // origin publishes signed versions; poison and shrink keep
        // last-good with errors instead of widening.
        let origin = FeedOrigin::start(FEED_V1, FEED_SIG_V1);
        let created: serde_json::Value = client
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
        assert_eq!(created["version"], "1");
        let refreshed: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh feed");
        assert_eq!(refreshed["version"], "2");
        assert_eq!(refreshed["entries"], 1);
        let mut feed_layers = BTreeMap::new();
        feed_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: vec![enclave_netpolicy::policy::RawListReference {
                    reference: "e2e-feed@stable".to_string(),
                    action: Action::Deny,
                    exceptions: Vec::new(),
                    categories: Vec::new(),
                }],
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
                        layers: feed_layers,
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
            .expect("set feed policy");
        assert_eq!(report["generation"], 2);
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(!ok, "feed-listed name must not resolve");
        // Publish v2: the channel follows and the new name blocks.
        origin.publish(FEED_V2, FEED_SIG_V2, "\"v2\"");
        let refreshed: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh feed v2");
        assert_eq!(refreshed["version"], "3");
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "updated feed name must not resolve");
        // Poison (stale signature over new bytes) keeps last-good.
        origin.publish("garbage\n", FEED_SIG_V2, "\"v3\"");
        let poisoned: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh poison");
        assert!(poisoned["kept_last_good"].as_bool().unwrap());
        assert!(poisoned["error"]
            .as_str()
            .unwrap_or("")
            .contains("minisign"));
        // Validly signed emptiness trips the shrink floor instead.
        origin.publish("", FEED_EMPTY_SIG, "\"v4\"");
        let shrunk: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh shrink");
        assert!(shrunk["kept_last_good"].as_bool().unwrap());
        let (ok, _) = exec_in(client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "last-good must still block after poison and shrink");
    }));
    fx.teardown(result);
}
