use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;

fn command_plugin(state: &std::path::Path, name: &str, enabled: bool, commands: &str) {
    let directory = state.join(format!("plugins/{name}"));
    fs::create_dir_all(directory.join("commands")).expect("plugin dir");
    for line in commands.lines() {
        let script = directory.join(format!("commands/{line}"));
        fs::write(&script, "#!/bin/sh\necho hi\n").expect("script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let mut manifest = format!(
        "[plugin]\nname = \"{name}\"\nkind = \"policy\"\nmode = \"oneshot\"\ncommand = \"/bin/sh\"\nenabled = {enabled}\n"
    );
    for line in commands.lines() {
        manifest.push_str(&format!("[[plugin.commands]]\nname = \"{line}\"\n"));
    }
    fs::write(directory.join("plugin.toml"), manifest).expect("manifest");
}

fn temp_state(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-external-test-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&path).expect("state");
    path
}

#[test]
fn find_command_matches_first_in_list_order() {
    let state = temp_state("find");
    command_plugin(&state, "aaa-first", true, "shared\nonly-first");
    command_plugin(&state, "zzz-second", true, "shared\nonly-second");
    let plugins = crate::plugin::list(&state).expect("plugins");
    let (plugin, command) = find_command(&plugins, "shared").expect("shared");
    assert_eq!(plugin.name, "aaa-first");
    assert_eq!(command.name, "shared");
    assert!(command.run.ends_with("commands/shared"));
    let (plugin, _) = find_command(&plugins, "only-second").expect("only-second");
    assert_eq!(plugin.name, "zzz-second");
    assert!(find_command(&plugins, "missing").is_none());
    let _ = fs::remove_dir_all(state);
}

#[test]
fn find_command_sees_disabled_plugins_for_a_better_error() {
    let state = temp_state("disabled");
    command_plugin(&state, "off", false, "dark");
    let plugins = crate::plugin::list(&state).expect("plugins");
    let (plugin, command) = find_command(&plugins, "dark").expect("dark");
    assert_eq!(plugin.name, "off");
    assert!(!plugin.enabled);
    assert_eq!(command.name, "dark");
    let _ = fs::remove_dir_all(state);
}
