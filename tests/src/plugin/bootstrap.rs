use std::fs;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use super::*;
use crate::plugin::bootstrap as bootstrap_hook;

fn bootstrap_plugin(state: &Path, name: &str, script_body: &str) -> PathBuf {
    let directory = state.join(format!("plugins/{name}"));
    fs::create_dir_all(&directory).expect("plugin dir");
    let script = directory.join("bootstrap.sh");
    write_script(&script, script_body);
    write_manifest(
        &directory.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"{name}\"\nkind = \"bootstrap\"\nmode = \"oneshot\"\ncommand = \"/bin/sh\"\nargs = [\"{}\"]\ntimeout_secs = 30\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\n",
            script.display(),
        ),
    );
    directory
}

fn tree_script(commands: &str) -> String {
    format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *bootstrap.build*)
      path=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
      mkdir -p "$path"
      {commands}
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{}}}}'
      ;;
  esac
done
"#,
    )
}

#[test]
fn bootstrap_build_installs_a_valid_plugin_tree() {
    let state = temp_state("bootstrap-install");
    bootstrap_plugin(
        &state,
        "bootstrap-test",
        &tree_script(
            r#"mkdir -p "$path/bin" "$path/etc"
      printf 'hi\n' > "$path/etc/hostname"
      ln -s ../etc/hostname "$path/bin/config-link"
      ln -s /etc/hostname "$path/abs-link"
      mkfifo "$path/etc/pipe""#,
        ),
    );
    let rootfs = state.join("sandboxes/demo/rootfs");
    fs::create_dir_all(&rootfs).expect("rootfs dir");
    bootstrap_hook::build(&state, "bootstrap-test", "example:1", &rootfs).expect("build");
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/hostname")).expect("hostname"),
        "hi\n"
    );
    assert_eq!(
        fs::read_link(rootfs.join("abs-link")).expect("rewritten link"),
        PathBuf::from("etc/hostname")
    );
    assert_eq!(
        fs::read_link(rootfs.join("bin/config-link")).expect("link"),
        PathBuf::from("../etc/hostname")
    );
    assert!(
        fs::read_dir(state.join("plugin-data/bootstrap-test/bootstrap"))
            .expect("staging root")
            .next()
            .is_none(),
        "staging is removed after install"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn bootstrap_build_rejects_an_escaping_tree() {
    let state = temp_state("bootstrap-escape");
    bootstrap_plugin(
        &state,
        "bootstrap-evil",
        &tree_script(r#"mkdir -p "$path/sub"; ln -s ../../evil "$path/sub/link""#),
    );
    let rootfs = state.join("sandboxes/demo/rootfs");
    fs::create_dir_all(&rootfs).expect("rootfs dir");
    let error = bootstrap_hook::build(&state, "bootstrap-evil", "example:1", &rootfs)
        .expect_err("escaping symlink must fail the build");
    assert!(
        error.to_string().contains("escaping the rootfs"),
        "unexpected error: {error}"
    );
    assert!(
        fs::read_dir(&rootfs).expect("rootfs").next().is_none(),
        "nothing is installed when validation fails"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn bootstrap_build_rejects_an_empty_tree() {
    let state = temp_state("bootstrap-empty");
    bootstrap_plugin(&state, "bootstrap-empty", &tree_script("true"));
    let rootfs = state.join("sandboxes/demo/rootfs");
    fs::create_dir_all(&rootfs).expect("rootfs dir");
    let error = bootstrap_hook::build(&state, "bootstrap-empty", "example:1", &rootfs)
        .expect_err("an empty tree must fail the build");
    assert!(
        error.to_string().contains("empty rootfs"),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(state);
}

fn validation_root(label: &str) -> PathBuf {
    let path = temp_state(label);
    fs::canonicalize(&path).expect("canonical root")
}

#[test]
fn bootstrap_validation_accepts_contained_links_and_fifos() {
    let root = validation_root("bootstrap-links-ok");
    fs::create_dir_all(root.join("sub")).expect("sub");
    fs::write(root.join("file"), "data").expect("file");
    std::os::unix::fs::symlink("sub/../file", root.join("hop")).expect("hop");
    std::os::unix::fs::symlink("hop", root.join("chain")).expect("chain");
    std::os::unix::fs::symlink(".", root.join("sub/self")).expect("self");
    std::os::unix::fs::symlink("nowhere/nothing", root.join("dangling")).expect("dangling");
    let status = std::process::Command::new("mkfifo")
        .arg(root.join("pipe"))
        .status()
        .expect("mkfifo");
    assert!(status.success());
    bootstrap_hook::validate_rootfs_tree(&root, "test").expect("contained tree");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bootstrap_rewrite_roots_absolute_links() {
    let root = validation_root("bootstrap-rewrite");
    fs::create_dir_all(root.join("etc")).expect("etc");
    fs::write(root.join("etc/hostname"), "hi\n").expect("hostname");
    std::os::unix::fs::symlink("/etc/hostname", root.join("abs")).expect("abs");
    fs::create_dir_all(root.join("a/b")).expect("a/b");
    fs::write(root.join("a/b/tool"), "tool\n").expect("tool");
    std::os::unix::fs::symlink("a/b", root.join("d")).expect("d");
    std::os::unix::fs::symlink("/a/b/tool", root.join("d/link")).expect("link");
    bootstrap_hook::rewrite_absolute_symlinks(&root, "test").expect("rewrite");
    assert_eq!(
        fs::read_link(root.join("abs")).expect("abs target"),
        PathBuf::from("etc/hostname")
    );
    // The parent `d` resolves to `a/b`, so the relative target is computed
    // from there: a lexical rewrite from `d` would wrongly give `../a/b/tool`.
    assert_eq!(
        fs::read_link(root.join("d/link")).expect("link target"),
        PathBuf::from("tool")
    );
    assert_eq!(
        fs::read_to_string(root.join("d/link")).expect("link content"),
        "tool\n"
    );
    bootstrap_hook::validate_rootfs_tree(&root, "test").expect("rewritten tree");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bootstrap_validation_rejects_escapes_and_sockets() {
    // `build` rewrites absolute links before validating; these cases pin the
    // validator itself, which must accept no absolute link it is shown.
    for (label, setup) in [
        ("absolute", "ln -s /etc/hostname link"),
        ("dotdot", "mkdir sub; ln -s ../.. sub/up"),
        ("chain", "ln -s mid link; ln -s ../evil mid"),
    ] {
        let root = validation_root(&format!("bootstrap-bad-{label}"));
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(setup)
            .current_dir(&root)
            .status()
            .expect("setup");
        assert!(status.success());
        let error = bootstrap_hook::validate_rootfs_tree(&root, "test")
            .expect_err("escaping tree must fail validation");
        assert!(
            error.to_string().contains("escaping the rootfs"),
            "{label}: unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(root);
    }

    let root = validation_root("bootstrap-socket");
    fs::write(root.join("file"), "data").expect("file");
    let _socket = UnixListener::bind(root.join("sock")).expect("socket");
    let error = bootstrap_hook::validate_rootfs_tree(&root, "test")
        .expect_err("a socket must fail validation");
    assert!(
        error.to_string().contains("unsupported entry"),
        "unexpected error: {error}"
    );
    drop(_socket);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bootstrap_validation_rejects_deep_link_chains() {
    let root = validation_root("bootstrap-chain");
    let mut previous = PathBuf::from("target");
    fs::write(root.join("target"), "data").expect("target");
    for depth in 0..45 {
        let name = format!("link-{depth}");
        std::os::unix::fs::symlink(&previous, root.join(&name)).expect("link");
        previous = PathBuf::from(name);
    }
    let error = bootstrap_hook::validate_rootfs_tree(&root, "test")
        .expect_err("a 45-hop chain must fail validation");
    assert!(
        error.to_string().contains("too many hops"),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(root);
}
