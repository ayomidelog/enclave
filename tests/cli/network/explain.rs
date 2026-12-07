use super::*;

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
    assert_eq!(
        args.file.as_deref(),
        Some(std::path::Path::new("policy.toml"))
    );
    assert_eq!(
        args.parts,
        vec!["https://github.com/ayomidelog/enclave".to_string()]
    );
    assert_eq!(args.method.as_deref(), Some("GET"));
    assert_eq!(args.port, Some(443));
    assert_eq!(
        args.ip,
        Some("140.82.114.4".parse().expect("test IP parses"))
    );
    assert_eq!(args.tier.as_deref(), Some("t4"));
}

#[test]
fn network_explain_takes_workspace_triples_without_a_file() {
    let cli = Cli::parse_from([
        "enclave",
        "network",
        "explain",
        "demo",
        "app",
        "example.com",
    ]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Explain(args) = command else {
        panic!("expected network explain command");
    };
    assert!(args.file.is_none());
    assert_eq!(
        args.parts,
        vec![
            "demo".to_string(),
            "app".to_string(),
            "example.com".to_string()
        ]
    );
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
