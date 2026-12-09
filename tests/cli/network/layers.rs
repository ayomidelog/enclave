use super::*;

fn network_layers_system(argv: &[&str]) -> NetworkSystemLayerCommand {
    let command = network_command(argv);
    let NetworkCommands::Layers { command } = command else {
        panic!("expected network layers command");
    };
    let NetworkLayersCommand::System { command } = command else {
        panic!("expected system layers command");
    };
    command
}

#[test]
fn network_layers_system_show_set_clear_parse() {
    assert!(matches!(
        network_layers_system(&["enclave", "network", "layers", "system", "show"]),
        NetworkSystemLayerCommand::Show
    ));
    let NetworkSystemLayerCommand::Set(args) = network_layers_system(&[
        "enclave",
        "network",
        "layers",
        "system",
        "set",
        "--file",
        "system.json",
    ]) else {
        panic!("expected layers system set command");
    };
    assert_eq!(args.file, std::path::PathBuf::from("system.json"));
    assert!(matches!(
        network_layers_system(&["enclave", "network", "layers", "system", "clear"]),
        NetworkSystemLayerCommand::Clear(_)
    ));
}
