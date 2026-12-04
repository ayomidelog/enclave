//! Top-level `network` commands: offline policy validate and explain.

use super::*;
use enclave::cli::NetworkCommands;

#[test]
fn network_validate_takes_a_policy_file() {
    let cli = Cli::parse_from(["enclave", "network", "validate", "--file", "policy.toml"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Validate(args) = command else {
        panic!("expected network validate command");
    };
    assert_eq!(args.file, std::path::PathBuf::from("policy.toml"));
}

#[test]
fn network_explain_takes_target_and_request_options() {
    let cli = Cli::parse_from([
        "enclave",
        "network",
        "explain",
        "--file",
        "policy.toml",
        "https://github.com/ayomidelog/enclave",
        "--method",
        "GET",
        "--port",
        "443",
        "--ip",
        "140.82.114.4",
        "--tier",
        "t4",
    ]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Explain(args) = command else {
        panic!("expected network explain command");
    };
    assert_eq!(args.target, "https://github.com/ayomidelog/enclave");
    assert_eq!(args.method.as_deref(), Some("GET"));
    assert_eq!(args.port, Some(443));
    assert_eq!(
        args.ip,
        Some("140.82.114.4".parse().expect("test IP parses"))
    );
    assert_eq!(args.tier.as_deref(), Some("t4"));
}

#[test]
fn network_explain_tier_rejects_unknown_values() {
    let parsed = Cli::try_parse_from([
        "enclave",
        "network",
        "explain",
        "--file",
        "policy.toml",
        "example.com",
        "--tier",
        "t9",
    ]);
    assert!(parsed.is_err());
}

#[test]
fn network_monitor_takes_sandbox_workspace_and_state() {
    let cli = Cli::parse_from(["enclave", "network", "monitor", "demo", "app", "on"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Monitor(args) = command else {
        panic!("expected network monitor command");
    };
    assert_eq!(args.sandbox, "demo");
    assert_eq!(args.workspace, "app");
    assert_eq!(args.state, "on");
    assert!(
        Cli::try_parse_from(["enclave", "network", "monitor", "demo", "app", "maybe"]).is_err()
    );
}

#[test]
fn network_log_takes_optional_filters() {
    let cli = Cli::parse_from([
        "enclave",
        "network",
        "log",
        "app",
        "--sandbox",
        "demo",
        "--verdict",
        "deny",
        "--name",
        "*.example.com",
        "--since-seq",
        "41",
        "--limit",
        "25",
    ]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Log(args) = command else {
        panic!("expected network log command");
    };
    assert_eq!(args.workspace.as_deref(), Some("app"));
    assert_eq!(args.sandbox.as_deref(), Some("demo"));
    assert_eq!(args.verdict.as_deref(), Some("deny"));
    assert_eq!(args.name.as_deref(), Some("*.example.com"));
    assert_eq!(args.since_seq, Some(41));
    assert_eq!(args.limit, Some(25));

    let bare = Cli::parse_from(["enclave", "network", "log"]);
    let Commands::Network { command } = bare.command else {
        panic!("expected network command");
    };
    assert!(matches!(command, NetworkCommands::Log(_)));
}

#[test]
fn network_summary_takes_workspace_and_top() {
    let cli = Cli::parse_from(["enclave", "network", "summary", "app", "--top", "5"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Summary(args) = command else {
        panic!("expected network summary command");
    };
    assert_eq!(args.workspace.as_deref(), Some("app"));
    assert_eq!(args.top, Some(5));
}
