use std::fs;

use super::*;

fn command_plugin(state: &Path, name: &str, manifest_extra: &str, files: &[(&str, &str)]) {
    let directory = state.join(format!("plugins/{name}"));
    fs::create_dir_all(&directory).expect("plugin dir");
    for (file, body) in files {
        let path = directory.join(file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("command dir");
        }
        write_script(&path, body);
    }
    write_manifest(
        &directory.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"{name}\"\nkind = \"policy\"\nmode = \"oneshot\"\ncommand = \"/bin/sh\"\n{manifest_extra}",
        ),
    );
}

#[test]
fn plugin_commands_resolve_to_executables_in_the_artifact() {
    let state = temp_state("plugin-commands");
    let extra = "[[plugin.commands]]\nname = \"login\"\ndescription = \"Log in\"\n".to_string()
        + "[[plugin.commands]]\nname = \"status\"\nrun = \"bin/custom-status\"\n";
    command_plugin(
        &state,
        "with-commands",
        &extra,
        &[
            ("commands/login", "#!/bin/sh\necho logged-in\n"),
            ("bin/custom-status", "#!/bin/sh\necho ok\n"),
        ],
    );
    let plugins = list(&state).expect("plugins");
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.name == "with-commands")
        .expect("plugin");
    assert_eq!(plugin.commands.len(), 2);
    assert_eq!(plugin.commands[0].name, "login");
    assert_eq!(plugin.commands[0].description, "Log in");
    assert!(plugin.commands[0].run.ends_with("commands/login"));
    assert_eq!(plugin.commands[1].name, "status");
    assert_eq!(plugin.commands[1].description, "");
    assert!(plugin.commands[1].run.ends_with("bin/custom-status"));
    let _ = fs::remove_dir_all(state);
}

#[test]
fn plugin_commands_reject_bad_declarations() {
    for (label, extra, files) in [
        (
            "bad-name",
            "[[plugin.commands]]\nname = \"has space\"\n",
            vec![("commands/has space", "#!/bin/sh\n")],
        ),
        (
            "absolute-run",
            "[[plugin.commands]]\nname = \"evil\"\nrun = \"/bin/evil\"\n",
            vec![],
        ),
        (
            "escaping-run",
            "[[plugin.commands]]\nname = \"evil\"\nrun = \"../evil\"\n",
            vec![],
        ),
        (
            "missing-file",
            "[[plugin.commands]]\nname = \"ghost\"\n",
            vec![],
        ),
        (
            "duplicate",
            "[[plugin.commands]]\nname = \"twice\"\n[[plugin.commands]]\nname = \"twice\"\n",
            vec![("commands/twice", "#!/bin/sh\n")],
        ),
    ] {
        let state = temp_state(&format!("plugin-commands-{label}"));
        command_plugin(&state, "bad", extra, &files);
        let manifest = state.join("plugins/bad/plugin.toml");
        assert!(
            validate_path(&manifest).is_err(),
            "{label} must fail validation"
        );
        let _ = fs::remove_dir_all(state);
    }
}
