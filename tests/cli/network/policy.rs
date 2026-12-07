use super::*;

pub(crate) fn network_command(argv: &[&str]) -> NetworkCommands {
    let cli = Cli::parse_from(argv.to_vec());
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    command
}

#[test]
fn network_show_takes_target_and_views() {
    let command = network_command(&["enclave", "network", "show", "demo", "app"]);
    let NetworkCommands::Show(args) = command else {
        panic!("expected network show command");
    };
    assert_eq!(args.sandbox, "demo");
    assert_eq!(args.workspace, "app");
    assert!(!args.effective);
    let command = network_command(&[
        "enclave",
        "network",
        "show",
        "demo",
        "app",
        "--effective",
        "--report",
    ]);
    let NetworkCommands::Show(args) = command else {
        panic!("expected network show command");
    };
    assert!(args.effective);
    assert!(args.report);
}

#[test]
fn network_set_requires_exactly_one_source() {
    let command = network_command(&[
        "enclave",
        "network",
        "set",
        "demo",
        "app",
        "--preset",
        "git-hosts",
    ]);
    let NetworkCommands::Set(args) = command else {
        panic!("expected network set command");
    };
    assert_eq!(args.preset.as_deref(), Some("git-hosts"));
    assert!(args.file.is_none());
    let command = network_command(&[
        "enclave",
        "network",
        "set",
        "demo",
        "app",
        "--file",
        "policy.toml",
    ]);
    let NetworkCommands::Set(args) = command else {
        panic!("expected network set command");
    };
    assert_eq!(args.file, Some(std::path::PathBuf::from("policy.toml")));
    assert!(
        Cli::try_parse_from(["enclave", "network", "set", "demo", "app"]).is_err(),
        "set needs a source"
    );
    assert!(
        Cli::try_parse_from([
            "enclave",
            "network",
            "set",
            "demo",
            "app",
            "--preset",
            "git-hosts",
            "--file",
            "policy.toml",
        ])
        .is_err(),
        "preset and file exclude each other"
    );
}

#[test]
fn network_allow_and_deny_take_matchers() {
    let command = network_command(&[
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "registry.npmjs.org",
        "*.npmjs.org",
        "--url",
        "https://github.com/ayomidelog/**",
        "--port",
        "443",
        "--protocol",
        "tcp",
        "--method",
        "GET",
        "--comment",
        "packages",
        "--id",
        "npm",
        "--for",
        "15m",
    ]);
    let NetworkCommands::Allow(args) = command else {
        panic!("expected network allow command");
    };
    assert_eq!(args.domains, vec!["registry.npmjs.org", "*.npmjs.org"]);
    assert_eq!(args.url, vec!["https://github.com/ayomidelog/**"]);
    assert_eq!(args.port, vec![443]);
    assert_eq!(args.protocol.as_deref(), Some("tcp"));
    assert_eq!(args.method, vec!["GET"]);
    assert_eq!(args.comment.as_deref(), Some("packages"));
    assert_eq!(args.id.as_deref(), Some("npm"));
    assert_eq!(args.for_.as_deref(), Some("15m"));

    let command = network_command(&[
        "enclave",
        "network",
        "deny",
        "demo",
        "app",
        "evil.example.com",
    ]);
    let NetworkCommands::Deny(args) = command else {
        panic!("expected network deny command");
    };
    assert_eq!(args.domains, vec!["evil.example.com"]);
    assert!(Cli::try_parse_from([
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "--protocol",
        "sctp"
    ])
    .is_err());
}

#[test]
fn network_rule_remove_mode_drift_parse() {
    let command = network_command(&["enclave", "network", "rule", "remove", "demo", "app", "npm"]);
    let NetworkCommands::Rule { command } = command else {
        panic!("expected network rule command");
    };
    let NetworkRuleCommand::Remove(args) = command;
    assert_eq!(args.id, "npm");

    let command = network_command(&["enclave", "network", "mode", "demo", "app", "monitor"]);
    let NetworkCommands::Mode(args) = command else {
        panic!("expected network mode command");
    };
    assert_eq!(args.mode, "monitor");
    assert!(Cli::try_parse_from(["enclave", "network", "mode", "demo", "app", "chaos"]).is_err());

    let command = network_command(&["enclave", "network", "drift", "demo", "app"]);
    assert!(matches!(command, NetworkCommands::Drift(_)));
}

#[test]
fn network_block_requires_explicit_scope() {
    let command = network_command(&[
        "enclave",
        "network",
        "block",
        "--all-workspaces",
        "evil.test",
        "--reason",
        "incident-1",
    ]);
    let NetworkCommands::Block(args) = command else {
        panic!("expected network block command");
    };
    assert_eq!(args.target, "evil.test");
    assert!(args.all_workspaces);
    assert_eq!(args.reason.as_deref(), Some("incident-1"));
    let parsed = Cli::try_parse_from(["enclave", "network", "block", "evil.test"]);
    assert!(parsed.is_err(), "scope acknowledgment is required");
}

#[test]
fn network_allow_takes_cidrs_labels_and_enforcement() {
    let command = network_command(&[
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "example.com",
        "--cidr",
        "10.0.0.0/8",
        "--label",
        "team=core",
        "--enforcement",
        "sni",
        "--protocol",
        "any",
    ]);
    let NetworkCommands::Allow(args) = command else {
        panic!("expected network allow command");
    };
    assert_eq!(args.cidr, vec!["10.0.0.0/8".to_string()]);
    assert_eq!(args.label, vec!["team=core".to_string()]);
    assert_eq!(args.enforcement.as_deref(), Some("sni"));
    assert_eq!(args.protocol.as_deref(), Some("any"));
}
