use std::collections::BTreeMap;

use base64::Engine;
use enclave_client::Client;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, RawIngressPolicy, RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
use serde_json::json;

/// Fake upstream address: loopback, off the beaten path of stub resolvers.
pub(crate) const FAKE_UPSTREAM: &str = "127.0.0.2";
pub(crate) const FAKE_NAME: &str = "svc.test";
/// A name the fake answers with public IP space (no rebinding trip).
pub(crate) const PUB_NAME: &str = "pub.test";
pub(crate) const PUB_ADDR: &str = "8.8.8.8";

pub(crate) fn netd_binary() -> String {
    let path = env!("CARGO_BIN_EXE_enclave-netd");
    assert!(
        std::path::Path::new(path).is_file(),
        "enclave-netd binary missing at {path}"
    );
    path.to_string()
}

pub(crate) fn exec_in(client: &Client, workspace: &str, argv: &[&str]) -> (bool, String) {
    let response: serde_json::Value = client
        .post(
            &format!("/v1/sandboxes/netpol/workspaces/{workspace}/exec"),
            Some(&json!({ "argv": argv })),
        )
        .expect("exec");
    let mut output = String::new();
    for key in ["stdout_base64", "stderr_base64"] {
        if let Some(encoded) = response[key].as_str() {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                output.push_str(&String::from_utf8_lossy(&decoded));
            }
        }
    }
    (response["exit_code"].as_i64().unwrap_or(-1) == 0, output)
}

/// Store a policy document through the daemon so `netd` supervision stays
/// in the daemon process: driving the setter in this process would fork a
/// second supervisor and fight the daemon over the bridge socket.
pub(crate) fn set_policy(client: &Client, bundle: &RawPolicyBundle) -> serde_json::Value {
    client
        .put(
            "/v1/sandboxes/netpol/workspaces/app/network",
            Some(&json!({ "policy": bundle })),
        )
        .expect("set policy")
}

pub(crate) fn allow_bundle(domain: &str, upstream: std::net::IpAddr, lan: &str) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: vec![RawRule {
                id: Some("web".to_string()),
                action: Action::Allow,
                domains: vec![domain.to_string()],
                urls: Vec::new(),
                // The answer is workspace-RFC1918, so the rule names the
                // range explicitly: the rebinding exception path.
                cidrs: vec![lan.to_string()],
                ports: Vec::new(),
                protocol: None,
                methods: Vec::new(),
                enforcement: None,
                comment: None,
                expires_at: None,
                labels: BTreeMap::new(),
            }],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Ip,
        dns: DnsPolicy {
            upstream: vec![upstream],
            ..DnsPolicy::default()
        },
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    }
}

pub(crate) fn raw_allow_rule(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: enclave_netpolicy::rule::Action::Allow,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: cidrs.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

pub(crate) fn raw_deny_rule(id: &str, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: enclave_netpolicy::rule::Action::Deny,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

pub(crate) fn deny_all_bundle() -> RawPolicyBundle {
    deny_all_bundle_with_ingress(RawIngressPolicy::default())
}

pub(crate) fn deny_all_bundle_with_ingress(ingress: RawIngressPolicy) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress,
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Ip,
        // Later generations re-admit the name, so the resolver must keep
        // pointing at the fake upstream rather than real DNS.
        dns: DnsPolicy {
            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
            ..DnsPolicy::default()
        },
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    }
}

pub(crate) fn extract_address(nslookup: &str) -> String {
    // The first "Address:" line names the server (with a port suffix);
    // answers follow their "Name:" line.
    let mut past_name = false;
    nslookup
        .lines()
        .find_map(|line| {
            let stripped = line.trim_start();
            if stripped.starts_with("Name:") {
                past_name = true;
                return None;
            }
            if past_name {
                stripped
                    .strip_prefix("Address:")
                    .map(|addr| addr.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("an answer address in:\n{nslookup}"))
}

pub(crate) fn client_hello_bytes(sni: Option<&str>, ech: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }
    if ech {
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
    }
    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0x00);
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut body = vec![0x01];
    let length = hello.len() as u32;
    body.extend_from_slice(&length.to_be_bytes()[1..]);
    body.extend_from_slice(&hello);
    let mut packet = vec![0x16, 0x03, 0x01];
    packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

/// Shell `printf` octal escapes for `bytes`, safe to embed in a
/// single-quoted format string (`%` doubled so it cannot format).
pub(crate) fn printf_escapes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if *byte == b'%' {
                "%%".to_string()
            } else {
                format!("\\{byte:03o}")
            }
        })
        .collect()
}

/// Registry view of one workspace: just the fields the test needs.
pub(crate) fn workspace_record(state: &std::path::Path, name: &str) -> (String, u32) {
    let registry: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(state.join("registry.json")).expect("read registry"),
    )
    .expect("parse registry");
    let sandboxes = registry["sandboxes"].as_object().expect("sandboxes");
    for sandbox in sandboxes.values() {
        for workspace in sandbox["workspaces"]
            .as_object()
            .expect("workspaces")
            .values()
        {
            if workspace["name"] == name {
                return (
                    workspace["assigned_ip"].as_str().expect("ip").to_string(),
                    workspace["runtime_pid"].as_u64().expect("pid") as u32,
                );
            }
        }
    }
    panic!("workspace {name} missing from registry");
}

pub(crate) fn workspace_dir_in_state(state: &std::path::Path, name: &str) -> std::path::PathBuf {
    let registry: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(state.join("registry.json")).expect("read registry"),
    )
    .expect("parse registry");
    for sandbox in registry["sandboxes"]
        .as_object()
        .expect("sandboxes")
        .values()
    {
        for workspace in sandbox["workspaces"]
            .as_object()
            .expect("workspaces")
            .values()
        {
            if workspace["name"] == name {
                return workspace["workspace_path"]
                    .as_str()
                    .expect("workspace path")
                    .into();
            }
        }
    }
    panic!("workspace {name} missing from registry");
}

pub(crate) fn nft_json(pid: u32, args: &[&str]) -> Option<serde_json::Value> {
    let pid_text = pid.to_string();
    let mut full = vec!["-t", pid_text.as_str(), "-n", "nft", "--json"];
    full.extend(args.iter());
    let output = std::process::Command::new("nsenter")
        .args(&full)
        .output()
        .expect("nsenter nft");
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

/// Sum of a verdict tag's packet counters across the egress chain.
pub(crate) fn chain_counters(pid: u32, tag: &str) -> u64 {
    let Some(rendered) = nft_json(pid, &["list", "chain", "inet", "enclave_ws", "enclave_out"])
    else {
        return 0;
    };
    let mut total = 0;
    for entry in rendered["nftables"].as_array().cloned().unwrap_or_default() {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        if rule.get("comment").and_then(|c| c.as_str()) != Some(tag) {
            continue;
        }
        for expr in rule
            .get("expr")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default()
        {
            if let Some(packets) = expr
                .get("counter")
                .and_then(|c| c.get("packets"))
                .and_then(|p| p.as_u64())
            {
                total += packets;
            }
        }
    }
    total
}

pub(crate) fn chain_deny_counters(pid: u32) -> u64 {
    chain_counters(pid, "enclave-deny")
}
