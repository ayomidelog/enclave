use super::*;

fn network_ca(argv: &[&str]) -> NetworkCaCommand {
    let command = network_command(argv);
    let NetworkCommands::Ca { command } = command else {
        panic!("expected network ca command");
    };
    command
}

#[test]
fn network_ca_show_parses() {
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "show"]),
        NetworkCaCommand::Show(_)
    ));
}

#[test]
fn network_ca_lifecycle_and_workspace_commands_parse() {
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "init"]),
        NetworkCaCommand::Init(_)
    ));
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "rotate"]),
        NetworkCaCommand::Rotate(_)
    ));
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "status"]),
        NetworkCaCommand::Status(_)
    ));
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "attach", "demo", "app"]),
        NetworkCaCommand::Attach(_)
    ));
    assert!(matches!(
        network_ca(&["enclave", "network", "ca", "detach", "demo", "app"]),
        NetworkCaCommand::Detach(_)
    ));
}
