use super::*;

fn network_learn(argv: &[&str]) -> NetworkLearnCommand {
    let command = network_command(argv);
    let NetworkCommands::Learn { command } = command else {
        panic!("expected network learn command");
    };
    command
}

#[test]
fn network_learn_show_and_generate_parse() {
    let NetworkLearnCommand::Show(args) = network_learn(&[
        "enclave", "network", "learn", "show", "demo", "app", "--top", "5",
    ]) else {
        panic!("expected learn show command");
    };
    assert_eq!(args.workspace, "app");
    assert_eq!(args.top, Some(5));
    let NetworkLearnCommand::Generate(args) = network_learn(&[
        "enclave",
        "network",
        "learn",
        "generate",
        "demo",
        "app",
        "--verdict",
        "would_deny",
        "--min-hits",
        "3",
        "--text",
    ]) else {
        panic!("expected learn generate command");
    };
    assert_eq!(args.verdict.as_deref(), Some("would_deny"));
    assert_eq!(args.min_hits, Some(3));
    assert!(args.text);
    assert!(Cli::try_parse_from([
        "enclave",
        "network",
        "learn",
        "generate",
        "demo",
        "app",
        "--verdict",
        "bogus",
    ])
    .is_err());
}
