use super::*;

#[test]
fn script_allows_flows_and_denies_the_rest() {
    let flows = vec![Flow {
        from_ip: "10.200.0.60".to_string(),
        to_ip: "10.200.0.61".to_string(),
        from_veth: "veth-60-aaaaaa".to_string(),
        to_veth: "veth-61-bbbbbb".to_string(),
        port: 5432,
        protocol: "tcp".to_string(),
        comment: "shop api -> db".to_string(),
    }];
    let veths = BTreeSet::from(["veth-60-aaaaaa".to_string(), "veth-61-bbbbbb".to_string()]);
    let script = render_script("enclave-mesh-12345678", &flows, &veths);
    assert!(
        script.contains("destroy table bridge enclave-mesh-12345678"),
        "{script}"
    );
    assert!(script.contains("ether type arp accept"), "{script}");
    assert!(
            script.contains("iifname \"veth-60-aaaaaa\" ether type ip ip saddr 10.200.0.60 ip daddr 10.200.0.61 tcp dport 5432 accept"),
            "{script}"
        );
    // Replies are port-bound and conntrack-gated: no reverse connects, no
    // spoofed sources.
    assert!(
            script.contains("iifname \"veth-61-bbbbbb\" ether type ip ip saddr 10.200.0.61 ip daddr 10.200.0.60 tcp sport 5432 ct state established,related accept"),
            "{script}"
        );
    assert!(script.contains("oifname"), "{script}");
    assert!(script.contains("counter drop"), "{script}");
}

#[test]
fn table_names_are_stable_and_distinct() {
    assert_eq!(
        table_name(Path::new("/var/lib/enclave")),
        table_name(Path::new("/var/lib/enclave"))
    );
    assert_ne!(
        table_name(Path::new("/var/lib/enclave")),
        table_name(Path::new("/tmp/other"))
    );
}

#[test]
fn protocols_normalize_and_reject() {
    assert_eq!(normalize_protocol("TCP").unwrap(), "tcp");
    assert_eq!(normalize_protocol("udp").unwrap(), "udp");
    assert!(normalize_protocol("sctp").is_err());
    assert!(normalize_protocol("").is_err());
}

#[test]
fn link_probe_sees_only_sandboxes_with_links() {
    let state_dir = std::env::temp_dir().join(format!(
        "enclave-mesh-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&state_dir).unwrap();
    crate::registry::ensure_registry(&state_dir).unwrap();
    assert!(!has_any_links(&state_dir).unwrap());
    crate::registry::with_registry_mut(&state_dir, |registry| {
        registry.sandboxes.insert(
            "sb".to_string(),
            crate::registry::RegistrySandbox {
                metadata: crate::sandbox::SandboxMetadata {
                    mesh_links: vec![crate::sandbox::MeshLink {
                        from_workspace: "a".to_string(),
                        to_workspace: "b".to_string(),
                        port: 5432,
                        protocol: "tcp".to_string(),
                    }],
                    ..Default::default()
                },
                workspaces: std::collections::BTreeMap::new(),
            },
        );
        Ok(())
    })
    .unwrap();
    assert!(has_any_links(&state_dir).unwrap());
    std::fs::remove_dir_all(&state_dir).unwrap();
}
