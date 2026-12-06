use super::*;

use std::os::unix::net::UnixStream;

use enclave_netd::record::DecisionRecord;
use enclave_netpolicy::rule::Protocol;

fn temp_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-netd-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

#[test]
fn binary_resolution_prefers_the_explicit_override() {
    let dir = temp_dir("binary");
    let fake = dir.join("fake-netd");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake");
    let previous = std::env::var_os(NETD_BINARY_ENV);
    std::env::set_var(NETD_BINARY_ENV, &fake);
    let resolved = netd_binary();
    match previous {
        Some(value) => std::env::set_var(NETD_BINARY_ENV, value),
        None => std::env::remove_var(NETD_BINARY_ENV),
    }
    assert_eq!(resolved, fake);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pump_ingests_records_and_stats_then_returns_on_eof() {
    let dir = temp_dir("pump");
    let (peer, pump_end) = UnixStream::pair().expect("socket pair");
    let workspace = format!("pump-ws-{}", std::process::id());
    let mut record = DecisionRecord::monitor_dns(
        "pump.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    record.workspace = Some(workspace.clone());
    let line = serde_json::to_string(&NetdToDaemon::Record(Box::new(record))).expect("encode");
    let stats = serde_json::to_string(&NetdToDaemon::Stats(Default::default())).expect("encode");
    let mut peer = peer;
    use std::io::Write;
    peer.write_all(line.as_bytes()).expect("write record");
    peer.write_all(b"\n").expect("newline");
    peer.write_all(stats.as_bytes()).expect("write stats");
    peer.write_all(b"\n").expect("newline");
    drop(peer);

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut reader = BufReader::new(pump_end);
    pump(&dir, &mut reader, &shutdown);

    let entries = decision_log::read_recent(&dir, None, Some(&workspace), None, 0, 10);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name.as_deref(), Some("pump.example"));
    assert!(entries[0].seq.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_connect_gives_up_promptly_on_shutdown() {
    let dir = temp_dir("connect");
    let missing = dir.join("nobody.sock");
    let shutdown = Arc::new(AtomicBool::new(true));
    let started = Instant::now();
    assert!(connect_control(&missing, &shutdown).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown must short-circuit the retry loop"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn gate_fixture() -> InsertionGate {
    InsertionGate::new()
}

fn applied_gate(ip: &str, generation: u64, rules: &[&str]) -> InsertionGate {
    let mut gate = InsertionGate::new();
    gate.set_applied(
        ip.parse().unwrap(),
        AppliedInfo {
            generation,
            rule_ids: rules.iter().map(ToString::to_string).collect(),
            list_ids: Vec::new(),
            url_hosts: Vec::new(),
            project: "default".to_string(),
            netns: None,
        },
    );
    gate
}

fn stub_target() -> InsertTarget {
    InsertTarget {
        sandbox: "sb".to_string(),
        workspace: "ws".to_string(),
        pid: 424242,
    }
}

#[test]
fn insertions_refuse_without_an_applied_policy() {
    let mut gate = gate_fixture();
    let ip = "10.200.9.11".parse().unwrap();
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::UnknownWorkspace.reason()));
}

#[test]
fn list_admissions_land_in_per_list_sets() {
    let mut gate = InsertionGate::new();
    gate.set_applied(
        "10.200.9.20".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: vec!["web".to_string()],
            list_ids: vec!["list:ads@3".to_string()],
            url_hosts: Vec::new(),
            project: "default".to_string(),
            netns: None,
        },
    );
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "evil.test",
        Some("list:ads@3"),
        &["203.0.113.7".parse().unwrap()],
        300,
        &|_| Some(stub_target()),
        &|_, set_v4, set_v6, _, _, comment| {
            seen.lock().unwrap().push((
                set_v4.to_string(),
                set_v6.to_string(),
                comment.to_string(),
            ));
            Ok(())
        },
    );
    assert!(admitted, "{reason:?}");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(
            "list_v4_0".to_string(),
            "list_v6_0".to_string(),
            "evil.test list:ads@3".to_string()
        )]
    );
    // Unapplied list references refuse like unknown rules.
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "evil.test",
        Some("list:other@1"),
        &["203.0.113.7".parse().unwrap()],
        300,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
}

#[test]
fn doh_coverage_comes_from_the_seeded_networks() {
    let dir = temp_dir("doh-cover");
    let addrs: Vec<std::net::IpAddr> = ["8.8.8.8", "203.0.113.9", "2001:4860:4860::8888"]
        .iter()
        .map(|addr| addr.parse().unwrap())
        .collect();
    let fresh = doh_uncovered_addrs(&dir, &addrs);
    assert_eq!(fresh, vec![addrs[1]]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doh_feeds_land_in_the_fixed_doh_sets() {
    let mut gate = applied_gate("10.200.9.21", 1, &["web"]);
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        1,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|addrs| addrs.to_vec(),
        &|_| Some(stub_target()),
        &|pid, set_v4, set_v6, addrs, ttl, comment| {
            seen.lock().unwrap().push((
                pid,
                set_v4.to_string(),
                set_v6.to_string(),
                addrs.to_vec(),
                ttl,
                comment.to_string(),
            ));
            Ok(())
        },
    );
    assert!(admitted, "{reason:?}");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(
            424242,
            "doh_v4".to_string(),
            "doh_v6".to_string(),
            vec!["8.8.8.8".parse().unwrap()],
            300,
            "dns.google doh-feed".to_string()
        )]
    );
    // Stale generations refuse like policy insertions: a previous
    // generation must not feed a fresh namespace's doh sets.
    let (admitted, _) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        0,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|addrs| addrs.to_vec(),
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    // Covered addresses admit without executing, so the feed never
    // converts a permanent static element into an expiring one.
    let (admitted, _) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        1,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|_| Vec::new(),
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(admitted);
}

#[test]
fn pushes_refuse_older_generations_and_pass_current() {
    let gate = applied_gate("10.200.9.22", 5, &["web"]);
    let ip = "10.200.9.22".parse().unwrap();
    assert!(gate.check_push(ip, 4).is_err());
    assert!(gate.check_push(ip, 5).is_ok());
    assert!(gate.check_push(ip, 6).is_ok());
    assert!(gate.check_push("10.200.9.23".parse().unwrap(), 1).is_ok());
}

#[test]
fn insertions_refuse_a_superseded_generation() {
    let mut gate = applied_gate("10.200.9.12", 3, &["npm", "r"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.12".parse().unwrap(),
        2,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::StaleGeneration.reason()));
}

#[test]
fn admissions_reach_exec_with_clamped_ttl_and_attribution() {
    let mut gate = applied_gate("10.200.9.13", 1, &["npm", "r"]);
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.13".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        99_999,
        &|_| Some(stub_target()),
        &|pid, set_v4, set_v6, addrs, ttl, comment| {
            seen.lock().unwrap().push((
                pid,
                set_v4.to_string(),
                set_v6.to_string(),
                addrs.to_vec(),
                ttl,
                comment.to_string(),
            ));
            Ok(())
        },
    );
    assert!(admitted);
    assert!(reason.is_none());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, 424242);
    assert_eq!(seen[0].1, "allowed_v4_0");
    assert_eq!(seen[0].2, "allowed_v6_0");
    assert_eq!(seen[0].4, MAX_INSERT_TTL_SECS);
    assert_eq!(seen[0].5, "registry.npmjs.org npm");
    assert_eq!(
        gate.counts.get(&"10.200.9.13".parse().unwrap()).copied(),
        Some((1, 0))
    );
}

#[test]
fn unknown_rules_refuse_and_defaults_map_to_shared_sets() {
    let mut gate = applied_gate("10.200.9.20", 1, &["npm"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("ghost"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::UnknownRule.reason()));
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "example.com",
        None,
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|pid, set_v4, set_v6, _, _, _| {
            seen.lock()
                .unwrap()
                .push((pid, set_v4.to_string(), set_v6.to_string()));
            Ok(())
        },
    );
    assert!(admitted);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(424242, "allowed_v4".to_string(), "allowed_v6".to_string())]
    );
}

#[test]
fn failed_executions_refuse_without_committing_capacity() {
    let mut gate = applied_gate("10.200.9.14", 1, &["npm", "r"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.14".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| anyhow::bail!("nft is gone"),
    );
    assert!(!admitted);
    assert!(reason.unwrap_or_default().contains("nft insertion failed"));
    assert!(!gate.counts.contains_key(&"10.200.9.14".parse().unwrap()));
}

#[test]
fn oversized_and_empty_insertions_short_circuit() {
    let mut gate = applied_gate("10.200.9.15", 1, &["npm", "r"]);
    let many = vec!["93.184.216.34".parse().unwrap(); MAX_ADDRS_PER_REQUEST + 1];
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.15".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &many,
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::Oversized.reason()));
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.15".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &[],
        310,
        &|_| panic!("lookup must not run"),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(admitted);
}

#[test]
fn rate_limit_trips_on_an_empty_bucket_and_refills() {
    let mut gate = applied_gate("10.200.9.16", 1, &["npm", "r"]);
    let ip: IpAddr = "10.200.9.16".parse().unwrap();
    gate.buckets.insert(
        ip,
        Bucket {
            tokens: 0.0,
            last: Instant::now(),
        },
    );
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::RateLimited.reason()));
    gate.buckets.insert(
        ip,
        Bucket {
            tokens: 0.0,
            last: Instant::now() - Duration::from_secs(10),
        },
    );
    let (admitted, _) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| Ok(()),
    );
    assert!(admitted);
}

#[test]
fn capacity_refuses_past_the_cap() {
    let mut gate = applied_gate("10.200.9.17", 1, &["npm", "r"]);
    let ip: IpAddr = "10.200.9.17".parse().unwrap();
    gate.counts.insert(ip, (SET_CAP_PER_WORKSPACE, 0));
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::AtCapacity.reason()));
}

#[test]
fn clearing_a_policy_releases_the_workspace() {
    let mut gate = applied_gate("10.200.9.18", 1, &["npm", "r"]);
    gate.clear("10.200.9.18".parse().unwrap());
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.18".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
}

#[test]
fn insertion_targets_resolve_from_the_registry() {
    let dir = temp_dir("target");
    let sandbox = crate::sandbox::SandboxMetadata {
        id: "sb-target".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: dir.join("sb").to_string_lossy().to_string(),
        rootfs_path: dir.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    };
    let workspace = crate::workspace::WorkspaceMetadata {
        id: "ws-target".to_string(),
        sandbox_id: sandbox.id.clone(),
        name: "ws".to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: dir.join("ws").to_string_lossy().to_string(),
        filesystem_path: dir.join("fs").to_string_lossy().to_string(),
        filesystem_mount_target: "/home".to_string(),
        home_mount_source_path: None,
        sandbox_rootfs_path: sandbox.rootfs_path.clone(),
        overlay_home_base_path: String::new(),
        overlay_home_upper_path: String::new(),
        overlay_home_work_path: String::new(),
        overlay_home_merged_path: String::new(),
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        status: crate::workspace::WorkspaceStatus::Running,
        runtime_pid: Some(424242),
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: crate::workspace::WorkspaceLimits::default(),
        assigned_ip: Some("10.200.9.19".to_string()),
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    crate::registry::with_registry_mut(&dir, |registry| {
        registry.sandboxes.insert(
            sandbox.id.clone(),
            crate::registry::RegistrySandbox {
                metadata: sandbox.clone(),
                workspaces: [(workspace.id.clone(), workspace.clone())]
                    .into_iter()
                    .collect(),
            },
        );
        Ok(())
    })
    .expect("write fixture registry");

    let target = resolve_insertion_target(&dir, "10.200.9.19".parse().unwrap()).expect("resolves");
    assert_eq!(target.pid, 424242);
    assert_eq!(target.workspace, "ws");
    assert!(resolve_insertion_target(&dir, "10.200.9.200".parse().unwrap()).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn push_lists_cover_only_live_documented_workspaces() {
    let dir = temp_dir("pushlist");
    let mut workspaces = std::collections::BTreeMap::new();
    let owners = [
        ("ws-run", std::process::id(), true, "10.200.9.70", true),
        ("ws-dead", 42424242, true, "10.200.9.71", true),
        ("ws-stop", std::process::id(), false, "10.200.9.72", true),
        ("ws-plain", std::process::id(), true, "10.200.9.73", false),
    ];
    for (name, pid, running, ip, documented) in owners {
        let workspace_path = dir.join(name);
        std::fs::create_dir_all(&workspace_path).expect("workspace dir");
        if documented {
            let bundle = serde_json::json!({
                "bundle": {
                    "layers": {"workspace": {"default": "deny", "rules": []}},
                    "mode": "enforce",
                    "enforcement": "ip"
                },
                "generation": 1
            });
            std::fs::write(workspace_path.join("netpolicy.json"), bundle.to_string()).expect("doc");
        }
        workspaces.insert(
            name.to_string(),
            crate::workspace::WorkspaceMetadata {
                id: name.to_string(),
                sandbox_id: "sb-push".to_string(),
                name: name.to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                last_request_at: None,
                last_process_activity_at: None,
                last_auto_snapshot_at: None,
                last_stopped_at: None,
                workspace_path: workspace_path.to_string_lossy().to_string(),
                filesystem_path: dir.join("fs").to_string_lossy().to_string(),
                filesystem_mount_target: "/home".to_string(),
                home_mount_source_path: None,
                sandbox_rootfs_path: String::new(),
                overlay_home_base_path: String::new(),
                overlay_home_upper_path: String::new(),
                overlay_home_work_path: String::new(),
                overlay_home_merged_path: String::new(),
                auth_providers: Vec::new(),
                owner: None,
                env_tokens: Vec::new(),
                published_ports: Vec::new(),
                status: if running {
                    crate::workspace::WorkspaceStatus::Running
                } else {
                    crate::workspace::WorkspaceStatus::Stopped
                },
                runtime_pid: running.then_some(pid),
                runtime_starttime_ticks: None,
                namespace_refs: Default::default(),
                keep_running: false,
                idle_stop_after_secs: None,
                destroy_after_secs: None,
                clear_tmp_on_restart: false,
                limits: crate::workspace::WorkspaceLimits::default(),
                assigned_ip: Some(ip.to_string()),
                snapshot_policy: Default::default(),
                cloned_from: None,
                template: None,
            },
        );
    }
    let sandbox = crate::sandbox::SandboxMetadata {
        id: "sb-push".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: dir.join("sb").to_string_lossy().to_string(),
        rootfs_path: dir.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    };
    crate::registry::with_registry_mut(&dir, |registry| {
        registry.sandboxes.insert(
            sandbox.id.clone(),
            crate::registry::RegistrySandbox {
                metadata: sandbox.clone(),
                workspaces,
            },
        );
        Ok(())
    })
    .expect("write fixture registry");
    let push = collect_push_list(&dir);
    assert_eq!(push.len(), 1);
    assert_eq!(push[0].0.to_string(), "10.200.9.70");
    assert_eq!(push[0].2, std::process::id());
    assert_eq!(push[0].4.generation, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_rejects_a_missing_binary_without_spawning() {
    let dir = temp_dir("missing");
    let control = dir.join("control.sock");
    let error = ensure_running_with(
        &dir,
        NetdOptions {
            binary: dir.join("no-such-netd"),
            listen: "127.0.0.1:0".parse().unwrap(),
            upstreams: vec!["127.0.0.1:53".parse().unwrap()],
            control: control.clone(),
        },
    )
    .expect_err("missing binary must fail fast");
    assert!(format!("{error:#}").contains("not found"));
    assert!(
        !control.exists(),
        "no supervisor may start when the binary is missing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bundle_url_hosts_collects_interceptable_bases() {
    use enclave_netpolicy::policy::{
        DefaultAction, DnsPolicy, Layer, Mode, QuicPolicy, RawIngressPolicy, RawLayerDocument,
        ResponsePolicy, TlsPolicy,
    };
    use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
    use std::collections::BTreeMap;

    let rule = |urls: &[&str]| RawRule {
        id: None,
        action: Action::Allow,
        domains: Vec::new(),
        urls: urls.iter().map(|url| url.to_string()).collect(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    };
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: vec![
                rule(&["https://git.example.com/org/**"]),
                rule(&["http://plain.example.com/**"]),
                rule(&["*://cdn.example.com/a/**", "not a url at all"]),
                rule(&["https://*.wild.example.com/**"]),
            ],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    let bundle = RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Sni,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    // https and any-scheme hosts as bases (wildcards constrain to
    // their base); plain http never takes a leaf; garbage skips.
    assert_eq!(
        bundle_url_hosts(&bundle),
        vec![
            "cdn.example.com".to_string(),
            "git.example.com".to_string(),
            "wild.example.com".to_string(),
        ]
    );
}

#[test]
fn issuer_unions_split_projects_and_share_snapshots() {
    let mut gate = InsertionGate::new();
    gate.set_applied(
        "10.200.0.2".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: Vec::new(),
            list_ids: Vec::new(),
            url_hosts: vec![
                "a.example.com".to_string(),
                "shared.example.com".to_string(),
            ],
            project: "agents".to_string(),
            netns: None,
        },
    );
    gate.set_applied(
        "10.200.0.3".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: Vec::new(),
            list_ids: Vec::new(),
            url_hosts: vec!["b.example.com".to_string()],
            project: "default".to_string(),
            netns: None,
        },
    );
    gate.snapshots.insert(
        ("ads".to_string(), "3".to_string()),
        vec![
            "shared.example.com".to_string(),
            "c.example.com".to_string(),
        ],
    );
    let unions = gate.issuer_unions();
    assert_eq!(
        unions.get("agents").cloned().unwrap_or_default(),
        vec![
            "a.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
    assert_eq!(
        unions.get("default").cloned().unwrap_or_default(),
        vec![
            "b.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
    gate.clear("10.200.0.2".parse().unwrap());
    let unions = gate.issuer_unions();
    assert!(!unions.contains_key("agents"));
    assert_eq!(
        unions.get("default").cloned().unwrap_or_default(),
        vec![
            "b.example.com".to_string(),
            "c.example.com".to_string(),
            "shared.example.com".to_string(),
        ]
    );
}

#[test]
fn snapshot_url_hosts_reads_compiled_files() {
    use enclave_netpolicy::lists::{parse, snapshot, ListFormat};
    let dir = temp_dir("snaphosts");
    let parsed = parse::parse(
        ListFormat::Url,
        "https://git.example.com/org/**\nhttp://plain.example.com/**\n",
        true,
    )
    .expect("parses");
    let bytes = snapshot::save(&parsed.entries).expect("saves");
    let path = dir.join("list.snap");
    std::fs::write(&path, &bytes).expect("write");
    assert_eq!(
        snapshot_url_hosts(&path),
        vec!["git.example.com".to_string()]
    );
    assert!(snapshot_url_hosts(&dir.join("missing")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
