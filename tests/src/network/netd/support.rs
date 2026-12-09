use super::*;

pub(crate) fn temp_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-netd-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

pub(crate) fn gate_fixture() -> InsertionGate {
    InsertionGate::new()
}

pub(crate) fn applied_gate(ip: &str, generation: u64, rules: &[&str]) -> InsertionGate {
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

pub(crate) fn stub_target() -> InsertTarget {
    InsertTarget {
        sandbox: "sb".to_string(),
        workspace: "ws".to_string(),
        pid: 424242,
    }
}
