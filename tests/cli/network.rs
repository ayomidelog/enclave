//! Top-level `network` commands: policy show/set/allow/deny/rule/mode/drift/preset,
//! offline validate and explain, and monitor/log/summary.

use super::*;
use enclave::cli::{
    NetworkCaCommand, NetworkCommands, NetworkLayersCommand, NetworkLearnCommand,
    NetworkListsCommand, NetworkPresetCommand, NetworkProfilesCommand, NetworkRuleCommand,
    NetworkSystemLayerCommand,
};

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

#[test]
fn network_monitor_takes_sandbox_workspace_and_state() {
    let cli = Cli::parse_from(["enclave", "network", "monitor", "demo", "app", "on"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Monitor(args) = command else {
        panic!("expected network monitor command");
    };
    assert_eq!(args.sandbox, "demo");
    assert_eq!(args.workspace, "app");
    assert_eq!(args.state, "on");
    assert!(
        Cli::try_parse_from(["enclave", "network", "monitor", "demo", "app", "maybe"]).is_err()
    );
}

#[test]
fn network_log_takes_optional_filters() {
    let cli = Cli::parse_from([
        "enclave",
        "network",
        "log",
        "app",
        "--sandbox",
        "demo",
        "--verdict",
        "deny",
        "--name",
        "*.example.com",
        "--since-seq",
        "41",
        "--limit",
        "25",
    ]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Log(args) = command else {
        panic!("expected network log command");
    };
    assert_eq!(args.workspace.as_deref(), Some("app"));
    assert_eq!(args.sandbox.as_deref(), Some("demo"));
    assert_eq!(args.verdict.as_deref(), Some("deny"));
    assert_eq!(args.name.as_deref(), Some("*.example.com"));
    assert_eq!(args.since_seq, Some(41));
    assert_eq!(args.limit, Some(25));

    let bare = Cli::parse_from(["enclave", "network", "log"]);
    let Commands::Network { command } = bare.command else {
        panic!("expected network command");
    };
    assert!(matches!(command, NetworkCommands::Log(_)));
}

#[test]
fn network_summary_takes_workspace_and_top() {
    let cli = Cli::parse_from(["enclave", "network", "summary", "app", "--top", "5"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    let NetworkCommands::Summary(args) = command else {
        panic!("expected network summary command");
    };
    assert_eq!(args.workspace.as_deref(), Some("app"));
    assert_eq!(args.top, Some(5));
}

fn network_command(argv: &[&str]) -> NetworkCommands {
    let cli = Cli::parse_from(argv.to_vec());
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    command
}

#[test]
fn network_show_takes_target_and_views() {
    let command = network_command(&["enclave", "network", "show", "demo", "app"]);
    let NetworkCommands::Show(args) = command else {
        panic!("expected network show command");
    };
    assert_eq!(args.sandbox, "demo");
    assert_eq!(args.workspace, "app");
    assert!(!args.effective);
    let command = network_command(&[
        "enclave",
        "network",
        "show",
        "demo",
        "app",
        "--effective",
        "--report",
    ]);
    let NetworkCommands::Show(args) = command else {
        panic!("expected network show command");
    };
    assert!(args.effective);
    assert!(args.report);
}

#[test]
fn network_set_requires_exactly_one_source() {
    let command = network_command(&[
        "enclave",
        "network",
        "set",
        "demo",
        "app",
        "--preset",
        "git-hosts",
    ]);
    let NetworkCommands::Set(args) = command else {
        panic!("expected network set command");
    };
    assert_eq!(args.preset.as_deref(), Some("git-hosts"));
    assert!(args.file.is_none());
    let command = network_command(&[
        "enclave",
        "network",
        "set",
        "demo",
        "app",
        "--file",
        "policy.toml",
    ]);
    let NetworkCommands::Set(args) = command else {
        panic!("expected network set command");
    };
    assert_eq!(args.file, Some(std::path::PathBuf::from("policy.toml")));
    assert!(
        Cli::try_parse_from(["enclave", "network", "set", "demo", "app"]).is_err(),
        "set needs a source"
    );
    assert!(
        Cli::try_parse_from([
            "enclave",
            "network",
            "set",
            "demo",
            "app",
            "--preset",
            "git-hosts",
            "--file",
            "policy.toml",
        ])
        .is_err(),
        "preset and file exclude each other"
    );
}

#[test]
fn network_allow_and_deny_take_matchers() {
    let command = network_command(&[
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "registry.npmjs.org",
        "*.npmjs.org",
        "--url",
        "https://github.com/ayomidelog/**",
        "--port",
        "443",
        "--protocol",
        "tcp",
        "--method",
        "GET",
        "--comment",
        "packages",
        "--id",
        "npm",
        "--for",
        "15m",
    ]);
    let NetworkCommands::Allow(args) = command else {
        panic!("expected network allow command");
    };
    assert_eq!(args.domains, vec!["registry.npmjs.org", "*.npmjs.org"]);
    assert_eq!(args.url, vec!["https://github.com/ayomidelog/**"]);
    assert_eq!(args.port, vec![443]);
    assert_eq!(args.protocol.as_deref(), Some("tcp"));
    assert_eq!(args.method, vec!["GET"]);
    assert_eq!(args.comment.as_deref(), Some("packages"));
    assert_eq!(args.id.as_deref(), Some("npm"));
    assert_eq!(args.for_.as_deref(), Some("15m"));

    let command = network_command(&[
        "enclave",
        "network",
        "deny",
        "demo",
        "app",
        "evil.example.com",
    ]);
    let NetworkCommands::Deny(args) = command else {
        panic!("expected network deny command");
    };
    assert_eq!(args.domains, vec!["evil.example.com"]);
    assert!(Cli::try_parse_from([
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "--protocol",
        "sctp"
    ])
    .is_err());
}

#[test]
fn network_rule_remove_mode_drift_parse() {
    let command = network_command(&["enclave", "network", "rule", "remove", "demo", "app", "npm"]);
    let NetworkCommands::Rule { command } = command else {
        panic!("expected network rule command");
    };
    let NetworkRuleCommand::Remove(args) = command;
    assert_eq!(args.id, "npm");

    let command = network_command(&["enclave", "network", "mode", "demo", "app", "monitor"]);
    let NetworkCommands::Mode(args) = command else {
        panic!("expected network mode command");
    };
    assert_eq!(args.mode, "monitor");
    assert!(Cli::try_parse_from(["enclave", "network", "mode", "demo", "app", "chaos"]).is_err());

    let command = network_command(&["enclave", "network", "drift", "demo", "app"]);
    assert!(matches!(command, NetworkCommands::Drift(_)));
}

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

#[test]
fn network_stats_parses() {
    let cli = Cli::parse_from(["enclave", "network", "stats"]);
    let Commands::Network { command } = cli.command else {
        panic!("expected network command");
    };
    assert!(matches!(command, NetworkCommands::Stats));
}

#[test]
fn network_block_requires_explicit_scope() {
    let command = network_command(&[
        "enclave",
        "network",
        "block",
        "--all-workspaces",
        "evil.test",
        "--reason",
        "incident-1",
    ]);
    let NetworkCommands::Block(args) = command else {
        panic!("expected network block command");
    };
    assert_eq!(args.target, "evil.test");
    assert!(args.all_workspaces);
    assert_eq!(args.reason.as_deref(), Some("incident-1"));
    let parsed = Cli::try_parse_from(["enclave", "network", "block", "evil.test"]);
    assert!(parsed.is_err(), "scope acknowledgment is required");
}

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

#[test]
fn network_allow_takes_cidrs_labels_and_enforcement() {
    let command = network_command(&[
        "enclave",
        "network",
        "allow",
        "demo",
        "app",
        "example.com",
        "--cidr",
        "10.0.0.0/8",
        "--label",
        "team=core",
        "--enforcement",
        "sni",
        "--protocol",
        "any",
    ]);
    let NetworkCommands::Allow(args) = command else {
        panic!("expected network allow command");
    };
    assert_eq!(args.cidr, vec!["10.0.0.0/8".to_string()]);
    assert_eq!(args.label, vec!["team=core".to_string()]);
    assert_eq!(args.enforcement.as_deref(), Some("sni"));
    assert_eq!(args.protocol.as_deref(), Some("any"));
}

#[test]
fn network_log_takes_follow_and_since() {
    let command = network_command(&["enclave", "network", "log", "--follow", "--since", "1h"]);
    let NetworkCommands::Log(args) = command else {
        panic!("expected network log command");
    };
    assert!(args.follow);
    assert_eq!(args.since.as_deref(), Some("1h"));
}
