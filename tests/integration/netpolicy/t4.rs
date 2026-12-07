use std::collections::BTreeMap;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
use serde_json::json;

use super::super::support::{
    pipe_to, raw_allow_rule, Fixture, MiniOrigin, FAKE_UPSTREAM, ORIGIN_IP,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_t4_filters_plaintext_by_url() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-t4");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // T4 filters plaintext requests by URL and method. The
        // origin serves both paths, so only the filter explains the
        // 403; dials go direct to the origin IP (no DNS), with the
        // name carried in Host, so rebinding never enters the picture.
        let _origin = MiniOrigin::start();
        let mut url_layers = BTreeMap::new();
        url_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["http://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: vec!["GET".to_string()],
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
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
                        layers: url_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Url,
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
            .expect("set url policy");
        assert_eq!(report["generation"], 2);
        let get = |target: &str| {
            pipe_to(
                client,
                "filed",
                format!("GET {target} HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
                ORIGIN_IP,
                80,
            )
        };
        let back = get("/pub/a");
        assert!(
            back.contains("200 OK") && back.contains("good"),
            "allowed path must relay: {back:?}"
        );
        let back = get("/secret/a");
        assert!(
            back.contains("403") && back.contains("Blocked by Enclave"),
            "denied path must 403: {back:?}"
        );
        // Pipelined keep-alive: one connection, two verdicts, paired.
        let back = pipe_to(client, "filed", 
            b"GET /pub/a HTTP/1.1\r\nHost: files.test\r\n\r\nGET /secret/a HTTP/1.1\r\nHost: files.test\r\n\r\n",
            ORIGIN_IP,
            80,
        );
        assert!(
            back.contains("200 OK") && back.contains("403"),
            "pipelined pair must split: {back:?}"
        );
        let t4_records: Vec<serde_json::Value> =
            std::fs::read_to_string(state.join("network").join("decisions.log"))
                .expect("read decision log")
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|entry: &serde_json::Value| entry["tier"] == "T4")
                .collect();
        assert!(
            t4_records.iter().any(|entry| entry["name"] == "files.test"
                && entry["verdict"] == "allow"
                && entry["url"] == "http://files.test/pub/a"),
            "T4 allow must log: {t4_records:?}"
        );
        assert!(
            t4_records.iter().any(|entry| entry["name"] == "files.test"
                && entry["verdict"] == "deny"
                && entry["url"] == "http://files.test/secret/a"),
            "T4 deny must log: {t4_records:?}"
        );
    }));
    fx.teardown(result);
}
