use super::*;

pub(super) fn run_workspace_network_command(
    ctx: &WorkspaceCommandContext<'_>,
    command: crate::cli::WorkspaceNetworkCommands,
) -> Result<()> {
    match command {
        crate::cli::WorkspaceNetworkCommands::Get(args) => {
            let response = send_managed(
                ctx.socket,
                "workspace.network.get",
                json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        crate::cli::WorkspaceNetworkCommands::Set(args) => {
            let mut request = json!({
                "sandbox": args.sandbox,
                "workspace": args.workspace,
            });
            if let Some(preset) = args.preset {
                request["network_preset"] = json!(preset);
            }
            if let Some(path) = args.policy_file {
                let policy: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
                request["network"] = policy;
            }
            let response = send_managed(ctx.socket, "workspace.network.set", request)?;
            if is_json() {
                return emit_json(response);
            }
            println!("updated workspace network policy");
            Ok(())
        }
    }
}
