//! One live phase: a booted daemon, a sandbox with app/server/filed,
//! and the fake upstream answering the policy names.
//!
//! Phases run one at a time behind [`phase_lock`]: the origins bind
//! fixed test-net addresses, so two phases racing would collide on
//! the same ports.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use enclave_client::Client;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawLayerDocument, TlsPolicy,
};
use enclave_netpolicy::rule::EnforcementLevel;
use serde_json::json;

use super::super::{ensure_tlsprobe, prepare_cached_rootfs, root_only, state_dir, TestDaemon};
use super::helpers::{allow_bundle, exec_in, workspace_record, FAKE_NAME, FAKE_UPSTREAM};
use super::origins::FakeUpstream;

static PHASE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct Fixture {
    pub(crate) tag: String,
    pub(crate) state: PathBuf,
    pub(crate) socket_dir: PathBuf,
    pub(crate) daemon: TestDaemon,
    pub(crate) client: Client,
    pub(crate) server_ip: String,
    pub(crate) app_ip: String,
    pub(crate) app_pid: u32,
    pub(crate) upstream: FakeUpstream,
    #[allow(dead_code)]
    _phase: MutexGuard<'static, ()>,
}

impl Fixture {
    pub(crate) fn boot(name: &str) -> Self {
        assert!(root_only(), "netpolicy phases need root");
        let held = PHASE_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let netd = super::helpers::netd_binary();
        let state = state_dir(name);
        let socket_dir = state_dir(&format!("{name}-socket"));
        let tag = state
            .file_name()
            .expect("state dir name")
            .to_string_lossy()
            .to_string();
        prepare_cached_rootfs(&state, "bookworm");
        ensure_tlsprobe(&state, "bookworm");
        let mut daemon = TestDaemon::new(&state, &socket_dir);
        let extra_roots = state.join("network").join("ca.crt");
        daemon.start_with_env(
            &[
                ("ENCLAVE_NETD_BIN", netd.as_str()),
                (
                    "ENCLAVE_EXTRA_ROOTS",
                    extra_roots.to_str().expect("ca path"),
                ),
            ],
            &[],
        );
        let client = Client::new(socket_dir.join("manager.sock"));
        client
            .put(
                "/v1/sandboxes/netpol",
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm"
                })),
            )
            .expect("ensure sandbox");
        client
            .put("/v1/sandboxes/netpol/workspaces/app", Some(&json!({})))
            .expect("ensure app");
        client
            .put("/v1/sandboxes/netpol/workspaces/server", Some(&json!({})))
            .expect("ensure server");
        let (server_ip, _) = workspace_record(&state, "server");
        let (app_ip, app_pid) = workspace_record(&state, "app");
        assert_ne!(server_ip, app_ip);
        let upstream = FakeUpstream::start(
            server_ip.parse().expect("server ip"),
            "8.8.8.8".parse().expect("public ip"),
            vec![
                (
                    "tls.test".to_string(),
                    "10.200.0.1".parse().expect("bridge"),
                ),
                (
                    "server.test".to_string(),
                    server_ip.parse().expect("server ip"),
                ),
                (
                    "redirect.test".to_string(),
                    "10.200.0.2".parse().expect("netd ip"),
                ),
                (
                    "dns.google".to_string(),
                    "203.0.113.9".parse().expect("doh ip"),
                ),
            ],
            vec![
                (
                    "cloaked.test".to_string(),
                    "tracker.test".to_string(),
                    "203.0.113.7".parse().expect("tracker ip"),
                ),
                (
                    "shroud.test".to_string(),
                    "dns.google".to_string(),
                    "203.0.113.10".parse().expect("cloaked doh ip"),
                ),
            ],
        );
        Self {
            tag,
            state,
            socket_dir,
            daemon,
            client,
            server_ip,
            app_ip,
            app_pid,
            upstream,
            _phase: held,
        }
    }

    pub(crate) fn ensure_filed(&self) {
        let bundle = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        self.client
            .post(
                "/v1/sandboxes/netpol/workspaces",
                Some(&json!({ "name": "filed", "network": bundle })),
            )
            .expect("ensure filed");
    }

    pub(crate) fn teardown(self, result: std::thread::Result<()>) {
        let client = Client::new(self.socket_dir.join("manager.sock"));
        for workspace in ["app", "filed"] {
            for attempt in 0..4 {
                let stopped: Result<serde_json::Value, _> = client.post(
                    &format!("/v1/sandboxes/netpol/workspaces/{workspace}/stop"),
                    Some(&serde_json::json!({})),
                );
                match stopped {
                    Ok(_) => break,
                    Err(error)
                        if error.code() == Some(enclave_protocol::ErrorCode::WorkspaceNotFound) =>
                    {
                        break
                    }
                    Err(error) => {
                        assert!(attempt < 3, "stop must converge: {error:?}");
                        std::thread::sleep(std::time::Duration::from_secs(2));
                    }
                }
            }
        }
        client
            .delete("/v1/sandboxes/netpol")
            .expect("destroy sandbox");
        self.daemon.cli_ok(&["daemon", "stop"]);
        let _ = std::process::Command::new("pkill")
            .args(["-9", "-f", self.tag.as_str()])
            .output();
        std::thread::sleep(Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(self.state);
        let _ = std::fs::remove_dir_all(self.socket_dir);
        drop(self.upstream);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }
}

/// The stock SNI-bundle TLS section: explicit proxy on, everything else
/// default.
pub(crate) fn base_tls() -> TlsPolicy {
    TlsPolicy {
        explicit_proxy: true,
        ..TlsPolicy::default()
    }
}

/// The SNI-enforced workspace bundle the proxy phases share.
pub(crate) fn sni_bundle(dns: DnsPolicy, tls: TlsPolicy) -> RawPolicyBundle {
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: vec![
                super::helpers::raw_allow_rule("tls", &["tls.test"], &["10.200.0.0/24"]),
                super::helpers::raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                super::helpers::raw_allow_rule("static", &[], &["10.200.0.1/32"]),
                super::helpers::raw_allow_rule("redirect", &["redirect.test"], &["10.200.0.0/24"]),
            ],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: enclave_netpolicy::policy::RawIngressPolicy::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns,
        response: Default::default(),
        quic: Default::default(),
        tls,
    }
}

/// Pipe raw bytes at a proxied destination; returns what came back.
pub(crate) fn pipe_to(
    client: &Client,
    workspace: &str,
    payload: &[u8],
    host: &str,
    port: u16,
) -> String {
    let cmd = format!(
        "printf '{}' | busybox nc -w 3 {host} {port}",
        super::helpers::printf_escapes(payload)
    );
    exec_in(client, workspace, &["sh", "-c", cmd.as_str()]).1
}

/// Slow drip: stdin stays open past the payload so the peek waits out
/// its deadline instead of seeing EOF.
pub(crate) fn pipe_hold(
    client: &Client,
    workspace: &str,
    payload: &[u8],
    hold_secs: u64,
    wait_secs: u64,
    host: &str,
    port: u16,
) -> String {
    let cmd = format!(
        "(printf '{}'; sleep {hold_secs}) | busybox nc -w {wait_secs} {host} {port}",
        super::helpers::printf_escapes(payload)
    );
    exec_in(client, workspace, &["sh", "-c", cmd.as_str()]).1
}

/// T3 decision records from the shared JSONL log.
pub(crate) fn t3_records(state: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(state.join("network").join("decisions.log"))
        .expect("read decision log")
        .lines()
        .filter_map(|line| {
            let entry: serde_json::Value = serde_json::from_str(line).ok()?;
            (entry["tier"] == "T3").then_some(entry)
        })
        .collect::<Vec<_>>()
}

/// The live nft ruleset of a workspace, read in its netns.
pub(crate) fn live_ruleset(state: &std::path::Path, workspace: &str) -> String {
    let (_, pid) = super::helpers::workspace_record(state, workspace);
    let output = std::process::Command::new("nsenter")
        .args([
            "-t",
            &pid.to_string(),
            "-n",
            "nft",
            "list",
            "table",
            "inet",
            "enclave_ws",
        ])
        .output()
        .expect("nsenter nft");
    String::from_utf8_lossy(&output.stdout).into_owned()
}
