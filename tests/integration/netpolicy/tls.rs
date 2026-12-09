use std::collections::BTreeMap;
use std::time::Duration;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument, TlsPolicy,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
use serde_json::json;

use super::super::support::{exec_in, raw_allow_rule, Fixture, TlsOrigin, FAKE_UPSTREAM};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_tls_interception_verifies_and_splices() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-tls");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fx.ensure_filed();
        // selective TLS interception. The origin presents a leaf
        // for files.test; the proxy terminates with its own issued
        // leaf, verifies upstream, and filters the decrypted requests.
        // The origin transcript proves /secret never arrived.
        let origin = TlsOrigin::start(state);
        // provision trust through the API, not the state dir.
        let ca: serde_json::Value = client.get("/v1/network/ca").expect("show ca");
        let ca_pem = ca["certificate_pem"].as_str().expect("ca pem").to_string();
        let fingerprint = ca["sha256"].as_str().expect("ca fingerprint");
        assert_eq!(fingerprint.len(), 64, "sha256 must be 64 hex chars");
        assert!(
            ca_pem.contains("BEGIN CERTIFICATE"),
            "ca must provision PEM"
        );
        let (ok, _) = exec_in(
            client,
            "filed",
            &[
                "sh",
                "-c",
                &format!("cat > /tmp/ca.crt <<'EOF'\n{ca_pem}EOF"),
            ],
        );
        assert!(ok, "ca must land in the workspace");
        for (file, target) in [
            ("/tmp/req-pub.txt", "/pub/a"),
            ("/tmp/req-secret.txt", "/secret/a"),
        ] {
            let (ok, _) = exec_in(
                client,
                "filed",
                &[
                    "sh",
                    "-c",
                    &format!(
                        "printf 'GET {target} HTTP/1.1\\r\\nHost: files.test\\r\\nConnection: close\\r\\n\\r\\n' > {file}"
                    ),
                ],
            );
            assert!(ok, "request file must land: {file}");
        }
        let (ok, _) = exec_in(
            client,
            "filed",
            &[
                "sh",
                "-c",
                "printf 'GET /pub/a HTTP/1.1\\r\\nHost: files.test\\r\\n\\r\\nGET /secret/a HTTP/1.1\\r\\nHost: files.test\\r\\n\\r\\n' > /tmp/req-both.txt",
            ],
        );
        assert!(ok, "pipelined request must land");
        let mut tls_layers = BTreeMap::new();
        tls_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files-http".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["http://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
                    RawRule {
                        id: Some("files-https".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["https://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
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
                        layers: tls_layers,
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
            .expect("set https url policy");
        assert_eq!(report["generation"], 2);
        let probe = |request: &str| {
            exec_in(
                client,
                "filed",
                &[
                    "tlsprobe",
                    "--ca",
                    "/tmp/ca.crt",
                    "--sni",
                    "files.test",
                    "--connect",
                    "10.200.0.2:443",
                    "--request",
                    request,
                ],
            )
        };
        let (ok, out) = probe("/tmp/req-pub.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("good"),
            "intercepted allow must relay: {out:?}"
        );
        let (ok, out) = probe("/tmp/req-secret.txt");
        assert!(
            ok && out.contains("403") && out.contains("Blocked by Enclave"),
            "intercepted deny must 403: {out:?}"
        );
        let (ok, out) = probe("/tmp/req-both.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("403"),
            "pipelined TLS pair must split: {out:?}"
        );
        let saw = origin.saw();
        assert!(saw.iter().any(|target| target == "/pub/a"), "{saw:?}");
        assert!(
            !saw.iter().any(|target| target == "/secret/a"),
            "denied request reached origin: {saw:?}"
        );
        let t4_tls: Vec<serde_json::Value> =
            std::fs::read_to_string(state.join("network").join("decisions.log"))
                .expect("read decision log")
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|entry: &serde_json::Value| {
                    entry["tier"] == "T4" && entry["url"] == "https://files.test/secret/a"
                })
                .collect();
        assert!(
            t4_tls.iter().any(|entry| entry["verdict"] == "deny"),
            "T4 https deny must log: {t4_tls:?}"
        );
        // verified upstream origination. A foreign CA's leaf for
        // the same name fails verification: the flow closes without a
        // relay and records UpstreamCertInvalid. The foreign origin
        // takes .3:443 (443 stays inside the host filter's web ports;
        // a fresh port would need host-rule coverage per tls_ports).
        // enclave0 is the daemon-owned bridge (see network::bridge);
        // the alias is idempotent across reruns via replace.
        let addr_out = std::process::Command::new("ip")
            .args(["addr", "replace", "10.200.0.3/32", "dev", "enclave0"])
            .output()
            .expect("alias .3 on the bridge");
        assert!(
            addr_out.status.success(),
            "bridge alias must apply: {addr_out:?}"
        );
        let foreign_dir = state.join("foreign-ca");
        std::fs::create_dir_all(&foreign_dir).expect("foreign ca dir");
        let foreign_ca = enclave_ca::ensure_ca(&foreign_dir).expect("foreign ca");
        let _foreign = TlsOrigin::start_on(&foreign_ca, "10.200.0.3", 443);
        let (ok, out) = exec_in(
            client,
            "filed",
            &[
                "tlsprobe",
                "--ca",
                "/tmp/ca.crt",
                "--sni",
                "files.test",
                "--connect",
                "10.200.0.3:443",
                "--request",
                "/tmp/req-pub.txt",
            ],
        );
        assert!(!ok, "foreign upstream must fail closed: {out:?}");
        // The deny races the probe's failure: poll briefly so async
        // record ingestion lands before the assert judges it.
        let bad_upstream: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T3" && entry["reason"] == "upstream_cert_invalid"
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
            bad_upstream
                .iter()
                .any(|entry| entry["name"] == "files.test"
                    && entry["dst_ip"] == "10.200.0.3"
                    && entry["dst_port"] == 443),
            "foreign upstream must log: {bad_upstream:?}"
        );
        // a client trusting the wrong CA rejects the issued leaf
        // and the flow dies unrelayed with a T3 deny record.
        let foreign_pem = std::fs::read_to_string(&foreign_ca.0).expect("read foreign ca");
        let (ok, _) = exec_in(
            client,
            "filed",
            &[
                "sh",
                "-c",
                &format!("cat > /tmp/foreign-ca.crt <<'EOF'\n{foreign_pem}EOF"),
            ],
        );
        assert!(ok, "foreign ca must land in the workspace");
        let (ok, _) = exec_in(
            client,
            "filed",
            &[
                "tlsprobe",
                "--ca",
                "/tmp/foreign-ca.crt",
                "--sni",
                "files.test",
                "--connect",
                "10.200.0.2:443",
                "--request",
                "/tmp/req-pub.txt",
            ],
        );
        assert!(!ok, "wrong-CA client must fail closed");
        let bad_client: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T3"
                            && entry["reason"] == "unknown_protocol"
                            && entry["name"] == "files.test"
                            && entry["dst_ip"] == "10.200.0.2"
                            && entry["dst_port"] == 443
                            && entry["policy_generation"] == 2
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
            !bad_client.is_empty(),
            "wrong-CA close must log: {bad_client:?}"
        );
        // Excluded hosts splice opaque: the same request the filter
        // denied now flows unjudged to the origin.
        let mut open_layers = BTreeMap::new();
        open_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files-https".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["https://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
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
                        layers: open_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Url,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: TlsPolicy {
                            no_intercept: vec!["files.test".to_string()],
                            ..Default::default()
                        },
                    }
                })),
            )
            .expect("set no-intercept policy");
        assert_eq!(report["generation"], 3);
        let (ok, out) = probe("/tmp/req-secret.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("classified"),
            "excluded host must splice opaque: {out:?}"
        );
    }));
    fx.teardown(result);
}
