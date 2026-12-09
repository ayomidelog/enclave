use std::fs;

use super::*;

#[test]
fn storage_plugins_require_a_resident_mode_and_known_stores() {
    let state = temp_state("storage-manifest");
    let directory = state.join("plugins/storage-invalid");
    fs::create_dir_all(&directory).expect("plugin dir");
    let manifest = directory.join("plugin.toml");
    for body in [
        "[plugin]\nname = \"storage-invalid\"\nkind = \"storage\"\nstores = [\"snapshots\"]\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n",
        "[plugin]\nname = \"storage-invalid\"\nkind = \"storage\"\nmode = \"long_lived\"\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n",
        "[plugin]\nname = \"storage-invalid\"\nkind = \"storage\"\nmode = \"long_lived\"\nstores = [\"other\"]\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n",
    ] {
        write_manifest(&manifest, body);
        assert!(validate_path(&manifest).is_err(), "{body}");
    }
    let _ = fs::remove_dir_all(state);
}
