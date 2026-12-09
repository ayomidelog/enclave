use super::*;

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

#[test]
fn network_stats_parses() {
    let cli = Cli::parse_from(["enclave", "network", "stats"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    assert!(matches!(command, NetworkCommands::Stats));
}

#[test]
fn network_log_takes_follow_and_since() {
    let command = network_command(&["enclave", "network", "log", "--follow", "--since", "1h"]);
    let NetworkCommands::Log(args) = command else {
        panic!("expected network log command");
    };
    assert!(args.follow);
    assert_eq!(args.since.as_deref(), Some("1h"));
}
