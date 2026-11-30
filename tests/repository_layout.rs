use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_files(root: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[test]
fn scripts_directory_contains_only_release_scripts() {
    let scripts_dir = repo_root().join("scripts");
    let mut names = fs::read_dir(scripts_dir)
        .expect("read scripts dir")
        .map(|entry| {
            entry
                .expect("script entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        vec![
            "install-remote.sh".to_string(),
            "install.sh".to_string(),
            "uninstall.sh".to_string(),
            "update.sh".to_string()
        ]
    );
}

#[test]
fn install_remote_targets_release_repository() {
    let installer = fs::read_to_string(repo_root().join("scripts/install-remote.sh"))
        .expect("read install-remote.sh");
    assert!(installer.contains("https://github.com/ayomidelog/enclave.git"));
    assert!(!installer.contains("Enclave-Beta"));
    assert!(installer.contains("cargo build --release --manifest-path"));
    assert!(!installer.contains("| grep"));
}

#[test]
fn test_suite_entrypoints_exist() {
    for path in [
        repo_root().join("tests/unit_suite.rs"),
        repo_root().join("tests/integration_suite.rs"),
        repo_root().join("tests/stress_suite.rs"),
    ] {
        assert!(
            path.is_file(),
            "missing test suite entrypoint {}",
            path.display()
        );
    }
}

#[test]
fn rust_and_script_files_have_no_unresolved_todo_markers() {
    let roots = [
        (repo_root().join("src"), "rs"),
        (repo_root().join("tests"), "rs"),
        (repo_root().join("scripts"), "sh"),
        (repo_root().join(".github/workflows"), "yml"),
    ];
    for (root, extension) in roots {
        for path in collect_files(&root, extension) {
            let text = fs::read_to_string(&path).expect("read file");
            for (line_number, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                let is_comment = if extension == "rs" {
                    trimmed.starts_with("//")
                        || trimmed.starts_with("/*")
                        || trimmed.starts_with("*/")
                } else {
                    trimmed.starts_with('#') && !trimmed.starts_with("#!")
                };
                let has_unresolved_marker = trimmed.contains("TODO")
                    || trimmed.contains("FIXME")
                    || trimmed.contains("XXX");
                assert!(
                    !(is_comment && has_unresolved_marker),
                    "unresolved marker left in {}:{}",
                    path.display(),
                    line_number + 1
                );
            }
        }
    }
}

#[test]
fn release_workflow_runs_verification_before_release() {
    let workflow = fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect("read release workflow");
    assert!(workflow.contains("workflow_dispatch:"));
    assert!(
        workflow.contains("tools/ci/verify.sh"),
        "the release must run the same verification a branch runs"
    );
    assert!(workflow.contains("cargo build --release --locked"));
    assert!(workflow.contains("softprops/action-gh-release@"));
    assert!(workflow.contains("# v3."));

    // The commands themselves live in the script, so that the release workflow and
    // the pull-request workflow cannot drift apart. Checking the workflow alone
    // would then pass on a script that had stopped checking anything, so the
    // checks are pinned here too.
    let verify = fs::read_to_string(repo_root().join("tools/ci/verify.sh"))
        .expect("read the verification script");
    for check in [
        "cargo fmt --all -- --check",
        "cargo check --workspace --all-targets --locked",
        "cargo clippy --workspace --all-targets --locked -- -D warnings",
        "cargo test --workspace --all-targets --locked",
        "--skip integration:: --skip stress::",
        "RUSTDOCFLAGS",
        "shellcheck",
        "tools/ci/check-markdown-fences.sh",
    ] {
        assert!(
            verify.contains(check),
            "the verification script must run {check}"
        );
    }
}

/// The stress suite drives repeated churn and concurrent lifecycle operations. It
/// needs the same host as the privileged suite, so it runs through the same script
/// that checks for it, and this pins that it is still wired in.
#[test]
fn continuous_integration_runs_the_stress_suite() {
    let workflow = fs::read_to_string(repo_root().join(".github/workflows/rust.yml"))
        .expect("read the rust workflow");
    assert!(
        workflow.contains("ENCLAVE_SUITE=stress_suite"),
        "the stress suite must be selected by name"
    );
    assert!(
        workflow.contains("tools/ci/privileged-suite.sh"),
        "the stress suite must go through the host checks"
    );
}

/// The published lifecycle report cannot go stale without a check failing.
///
/// The report is measured on a privileged host and committed, so no hosted runner
/// can regenerate it. What both workflows can do is refuse a report that predates
/// the script that produces it, and this pins that they do.
#[test]
fn the_lifecycle_report_check_is_wired_into_ci() {
    for workflow in [
        ".github/workflows/rust.yml",
        ".github/workflows/release.yml",
    ] {
        let text = fs::read_to_string(repo_root().join(workflow))
            .unwrap_or_else(|error| panic!("read {workflow}: {error}"));
        assert!(
            text.contains("tools/ci/check-lifecycle-report.sh"),
            "{workflow} must check that the lifecycle report is current"
        );
    }
}

/// The scripts the workflows call are committed with their executable bit.
///
/// A workflow that references a script which is not committed, or is committed
/// without the bit, fails on the runner rather than here.
#[test]
fn the_ci_helper_scripts_are_committed_and_executable() {
    use std::os::unix::fs::PermissionsExt;

    for name in [
        "privileged-suite.sh",
        "verify.sh",
        "check-lifecycle-report.sh",
        "collect-host-state.sh",
        "check-markdown-fences.sh",
    ] {
        let path = repo_root().join("tools/ci").join(name);
        let metadata = fs::metadata(&path)
            .unwrap_or_else(|error| panic!("tools/ci/{name} is missing: {error}"));
        assert!(
            metadata.permissions().mode() & 0o111 != 0,
            "tools/ci/{name} must be executable"
        );
    }
}

/// Every test module lives in the `tests/` tree, mounted by a `#[path]` attribute.
///
/// One layout for the whole repository is what makes a module's tests findable: a
/// reader looks in one place whether the module has a `#[cfg(test)]` block or not. An
/// inline `mod tests` is the other convention, and having two is how a reader ends up
/// checking each file to learn which it chose. The check is on the attribute rather
/// than on the file contents, so it is exact.
#[test]
fn test_modules_live_in_the_tests_tree() {
    for path in collect_files(&repo_root().join("src"), "rs") {
        let text = fs::read_to_string(&path).expect("read source file");
        for (line_number, line) in text.lines().enumerate() {
            assert!(
                !line.trim_start().starts_with("mod tests {"),
                "{}:{} declares an inline test module; move it to tests/src/ and mount \
                 it with #[path]",
                path.display(),
                line_number + 1
            );
        }
    }
}

/// Every `#[path]` mount in `src/` points at a file that exists.
///
/// A missing mount target is a build error, so this cannot fail on a tree that
/// compiles; what it catches is a mount that was renamed or removed in `src/` while the
/// file in `tests/` was left behind, which would otherwise be dead weight nothing
/// compiles.
#[test]
fn every_test_mount_points_at_a_committed_file() {
    for path in collect_files(&repo_root().join("src"), "rs") {
        let text = fs::read_to_string(&path).expect("read source file");
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("#[path = ") else {
                continue;
            };
            let Some(target) = rest
                .trim_end_matches(']')
                .trim_matches('"')
                .strip_suffix('"')
            else {
                continue;
            };
            let resolved = path.parent().expect("a file has a parent").join(target);
            assert!(
                resolved.is_file(),
                "{} mounts {} which does not exist",
                path.display(),
                resolved.display()
            );
        }
    }
}

/// The privileged suite is wired into CI, and the wiring stays complete.
///
/// The suite is the only coverage of what a lifecycle operation does to the
/// host, and it is `#[ignore]`d so `cargo test` never runs it. That makes the
/// workflow the only thing that does, and a step removed from it would take the
/// coverage away without failing anything else. This pins the parts that matter:
/// the runner installs the tools the suite shells out to, and the suite is run
/// through the script that checks for them first.
#[test]
fn continuous_integration_runs_the_privileged_suite() {
    let workflow = fs::read_to_string(repo_root().join(".github/workflows/rust.yml"))
        .expect("read the rust workflow");
    assert!(
        workflow.contains("tools/ci/privileged-suite.sh"),
        "the privileged suite must be run through the script that checks the host first"
    );
    // The suite shells out to the same tools the daemon does, and builds its
    // fixture rootfs from a static shell, so a runner without them fails in the
    // middle of a test rather than before it.
    for tool in [
        "busybox-static",
        "iproute2",
        "iptables",
        "util-linux",
        "e2fsprogs",
    ] {
        assert!(
            workflow.contains(tool),
            "the privileged job must install {tool}"
        );
    }
    // sudo resets PATH, so the toolchain the repository pins has to be passed
    // through explicitly or the job builds with a cargo too old for the lockfile.
    assert!(
        workflow.contains("sudo -E env"),
        "the privileged job must run with the pinned toolchain on PATH"
    );
}

/// The script that runs the privileged suite exists and is executable.
///
/// A workflow referencing a script that is not committed, or is committed without
/// its executable bit, fails on the runner rather than here.
#[test]
fn the_privileged_suite_runner_is_committed_and_executable() {
    use std::os::unix::fs::PermissionsExt;

    let path = repo_root().join("tools/ci/privileged-suite.sh");
    let metadata = fs::metadata(&path)
        .unwrap_or_else(|error| panic!("the privileged suite runner is missing: {error}"));
    assert!(
        metadata.permissions().mode() & 0o111 != 0,
        "{} must be executable",
        path.display()
    );
    let text = fs::read_to_string(&path).expect("read the privileged suite runner");
    // The script is what turns a missing tool into a statement about the host,
    // so it has to name the packages rather than only the binaries.
    for expected in ["busybox", "iproute2", "iptables", "e2fsprogs"] {
        assert!(
            text.contains(expected),
            "the runner must name {expected} as a host requirement"
        );
    }
}

#[test]
fn openapi_matches_the_implemented_control_routes() {
    let schema = fs::read_to_string(repo_root().join("schemas/v1/openapi.json"))
        .expect("read OpenAPI schema");
    for path in [
        "/v1/daemon/stop",
        "/v1/operations/{id}/logs",
        "/v1/sandboxes/{sandbox}/wait",
        "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}",
        "/v1/sandboxes/{sandbox}/workspaces/{workspace}/files",
        "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ls",
    ] {
        assert!(schema.contains(path), "OpenAPI is missing {path}");
    }
    assert!(
        !schema.contains("/workspaces/{workspace}/v1/files"),
        "OpenAPI still advertises the malformed file path"
    );
}
