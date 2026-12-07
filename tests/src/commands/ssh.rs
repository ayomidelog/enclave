use super::is_local_only;
use crate::cli::{
    AuthCommands, AuthListArgs, AuthStateArgs, Cli, Commands, CompletionsArgs, ConfigCommands,
    ConfigShowArgs, DaemonCommands, DoctorArgs, RootfsCommands, RootfsFetchArgs, RuntimeCommands,
    RuntimeListArgs, ServiceCommands, StopArgs, ValidateArgs,
};
use clap::Parser;

fn parsed(argv: &[&str]) -> Commands {
    let mut full = vec!["enclave"];
    full.extend(argv.iter().copied());
    Cli::try_parse_from(full).expect("parse").command
}

#[test]
fn local_only_commands_are_exactly_the_local_ones() {
    let local = vec![
        Commands::Config {
            command: ConfigCommands::Show(ConfigShowArgs { effective: false }),
        },
        Commands::Auth {
            command: AuthCommands::List(AuthListArgs {
                state: AuthStateArgs {
                    state_dir: "/tmp".into(),
                },
                user: None,
            }),
        },
        Commands::Runtime {
            command: RuntimeCommands::List(RuntimeListArgs { prefix: None }),
        },
        Commands::Service {
            command: ServiceCommands::Status,
        },
        Commands::Rootfs {
            command: RootfsCommands::Fetch(RootfsFetchArgs {
                state_dir: "/tmp".into(),
                suite: None,
                base: false,
                replace: false,
                url: "https://example.invalid/rootfs".to_string(),
            }),
        },
        Commands::Init,
        Commands::Validate(ValidateArgs { file: None }),
        Commands::Completions(CompletionsArgs {
            shell: clap_complete::Shell::Bash,
        }),
        Commands::Doctor(DoctorArgs {
            repair: false,
            host: true,
        }),
        parsed(&["daemon", "start"]),
        parsed(&["daemon", "run"]),
    ];
    for command in &local {
        assert!(is_local_only(command), "{command:?} must be local-only");
    }

    let remote = vec![
        Commands::Ping,
        Commands::Health,
        Commands::List,
        Commands::Doctor(DoctorArgs {
            repair: false,
            host: false,
        }),
        Commands::Daemon {
            command: Box::new(DaemonCommands::Stop(StopArgs { force: false })),
        },
        Commands::Daemon {
            command: Box::new(DaemonCommands::Status),
        },
        parsed(&["daemon", "drain"]),
    ];
    for command in &remote {
        assert!(!is_local_only(command), "{command:?} must use the daemon");
    }
}
