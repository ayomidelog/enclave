use super::*;

fn network_profiles(argv: &[&str]) -> NetworkProfilesCommand {
    let command = network_command(argv);
    let NetworkCommands::Profiles { command } = command else {
        panic!("expected network profiles command");
    };
    command
}

#[test]
fn network_profiles_catalog_show_set_delete_parse() {
    assert!(matches!(
        network_profiles(&["enclave", "network", "profiles", "catalog"]),
        NetworkProfilesCommand::Catalog
    ));
    let NetworkProfilesCommand::Set(args) = network_profiles(&[
        "enclave",
        "network",
        "profiles",
        "set",
        "strict",
        "--file",
        "strict.json",
    ]) else {
        panic!("expected profiles set command");
    };
    assert_eq!(args.file, Some(std::path::PathBuf::from("strict.json")));
    assert!(Cli::try_parse_from(["enclave", "network", "profiles", "set", "strict"]).is_err());
    let NetworkProfilesCommand::Delete(args) =
        network_profiles(&["enclave", "network", "profiles", "delete", "strict"])
    else {
        panic!("expected profiles delete command");
    };
    assert_eq!(args.name, "strict");
}
