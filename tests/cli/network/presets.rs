use super::*;

#[test]
fn network_preset_list_and_show_parse() {
    let command = network_command(&["enclave", "network", "preset", "list"]);
    let NetworkCommands::Preset { command } = command else {
        panic!("expected network preset command");
    };
    assert!(matches!(command, NetworkPresetCommand::List));
    let command = network_command(&["enclave", "network", "preset", "show", "git-hosts"]);
    let NetworkCommands::Preset { command } = command else {
        panic!("expected network preset command");
    };
    let NetworkPresetCommand::Show(args) = command else {
        panic!("expected preset show command");
    };
    assert_eq!(args.name, "git-hosts");
}
