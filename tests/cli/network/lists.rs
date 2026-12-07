use super::*;

fn network_lists(argv: &[&str]) -> NetworkListsCommand {
    let command = network_command(argv);
    let NetworkCommands::Lists { command } = command else {
        panic!("expected network lists command");
    };
    command
}

#[test]
fn network_lists_catalog_show_channel_refresh_delete_parse() {
    assert!(matches!(
        network_lists(&["enclave", "network", "lists", "catalog"]),
        NetworkListsCommand::Catalog
    ));
    let NetworkListsCommand::Show(args) =
        network_lists(&["enclave", "network", "lists", "show", "team"])
    else {
        panic!("expected lists show command");
    };
    assert_eq!(args.name, "team");
    let NetworkListsCommand::Channel(args) = network_lists(&[
        "enclave", "network", "lists", "channel", "team", "stable", "3",
    ]) else {
        panic!("expected lists channel command");
    };
    assert_eq!(args.channel, "stable");
    assert_eq!(args.version, "3");
    let NetworkListsCommand::Refresh(args) =
        network_lists(&["enclave", "network", "lists", "refresh"])
    else {
        panic!("expected lists refresh command");
    };
    assert_eq!(args.name, None);
    let NetworkListsCommand::Delete(args) = network_lists(&[
        "enclave",
        "network",
        "lists",
        "delete",
        "team",
        "--version",
        "2",
    ]) else {
        panic!("expected lists delete command");
    };
    assert_eq!(args.version.as_deref(), Some("2"));
}

#[test]
fn network_lists_create_update_take_file_or_text() {
    let NetworkListsCommand::Create(args) = network_lists(&[
        "enclave",
        "network",
        "lists",
        "create",
        "team",
        "--format",
        "cidr",
        "--file",
        "nets.txt",
        "--feed-url",
        "https://example.com/feed",
        "--feed-key",
        "key",
        "--feed-refresh",
        "3600",
    ]) else {
        panic!("expected lists create command");
    };
    assert_eq!(args.format, "cidr");
    assert_eq!(args.file, Some(std::path::PathBuf::from("nets.txt")));
    assert_eq!(args.feed_url.as_deref(), Some("https://example.com/feed"));
    assert_eq!(args.feed_refresh, 3600);
    assert!(Cli::try_parse_from([
        "enclave", "network", "lists", "create", "team", "--file", "a", "--text", "b",
    ])
    .is_err());
    assert!(Cli::try_parse_from(["enclave", "network", "lists", "create", "team"]).is_err());
    let NetworkListsCommand::Update(args) = network_lists(&[
        "enclave", "network", "lists", "update", "team", "--text", "a.test",
    ]) else {
        panic!("expected lists update command");
    };
    assert_eq!(args.text.as_deref(), Some("a.test"));
    let NetworkListsCommand::Entries(args) = network_lists(&[
        "enclave", "network", "lists", "entries", "team", "--add", "a.test", "--add", "b.test",
        "--remove", "c.test",
    ]) else {
        panic!("expected lists entries command");
    };
    assert_eq!(args.add, vec!["a.test".to_string(), "b.test".to_string()]);
    assert_eq!(args.remove, vec!["c.test".to_string()]);
}
