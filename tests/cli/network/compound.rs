use super::*;

#[test]
fn network_ceiling_feed_profile_report_parse() {
    use enclave::cli::{NetworkCeilingCommand, NetworkFeedCommand, NetworkProfileCommand};
    let command = network_command(&["enclave", "network", "ceiling", "show"]);
    assert!(matches!(
        command,
        NetworkCommands::Ceiling {
            command: NetworkCeilingCommand::Show(_)
        }
    ));
    let command = network_command(&[
        "enclave",
        "network",
        "ceiling",
        "set",
        "--deny-preset",
        "internet",
        "--deny-default-allow",
        "--allow-domains",
        "**.example.com",
        "--allow-cidrs",
        "10.0.0.0/8",
    ]);
    let NetworkCommands::Ceiling { command } = command else {
        panic!("expected network ceiling command");
    };
    let NetworkCeilingCommand::Set(args) = command else {
        panic!("expected ceiling set");
    };
    assert_eq!(args.deny_preset, vec!["internet".to_string()]);
    assert!(args.deny_default_allow);
    assert_eq!(args.allow_domains, vec!["**.example.com".to_string()]);
    assert_eq!(args.allow_cidrs, vec!["10.0.0.0/8".to_string()]);
    let command = network_command(&["enclave", "network", "feed", "list"]);
    assert!(matches!(
        command,
        NetworkCommands::Feed {
            command: NetworkFeedCommand::List
        }
    ));
    let command = network_command(&["enclave", "network", "feed", "add", "ads", "feed.json"]);
    assert!(matches!(
        command,
        NetworkCommands::Feed {
            command: NetworkFeedCommand::Add(_)
        }
    ));
    let command = network_command(&[
        "enclave", "network", "profile", "save", "demo", "app", "install",
    ]);
    assert!(matches!(
        command,
        NetworkCommands::Profile {
            command: NetworkProfileCommand::Save(_)
        }
    ));
    let command = network_command(&[
        "enclave", "network", "profile", "use", "demo", "app", "install",
    ]);
    assert!(matches!(
        command,
        NetworkCommands::Profile {
            command: NetworkProfileCommand::Use(_)
        }
    ));
    let command = network_command(&[
        "enclave", "network", "report", "--since", "7d", "--format", "csv",
    ]);
    let NetworkCommands::Report(args) = command else {
        panic!("expected network report command");
    };
    assert_eq!(args.since.as_deref(), Some("7d"));
    assert_eq!(args.format, "csv");
}

#[test]
fn network_lists_diff_rollback_and_project_layers_parse() {
    let command = network_command(&[
        "enclave", "network", "lists", "diff", "ads", "--from", "1", "--to", "2",
    ]);
    assert!(matches!(command, NetworkCommands::Lists { .. }));
    let command = network_command(&["enclave", "network", "lists", "rollback", "ads", "1"]);
    assert!(matches!(command, NetworkCommands::Lists { .. }));
    let command = network_command(&["enclave", "network", "layers", "project", "show"]);
    assert!(matches!(command, NetworkCommands::Layers { .. }));
}
