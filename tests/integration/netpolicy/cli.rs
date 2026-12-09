use serde_json::json;

use super::super::support::{deny_all_bundle, set_policy, Fixture};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_cli_drives_the_surface() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-cli");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        set_policy(client, &deny_all_bundle());
        client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/network/mode",
                Some(&json!({ "mode": "monitor" })),
            )
            .expect("set mode");
        // The CLI drives the same surface end to end.
        let cli = |args: &[&str]| {
            let output = fx.daemon.cli(args);
            assert!(
                output.status.success(),
                "enclave {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr),
            );
            String::from_utf8_lossy(&output.stdout).to_string()
        };
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("generation 2"), "{shown}");
        assert!(shown.contains("monitor"), "{shown}");
        let effective = cli(&["network", "show", "netpol", "app", "--effective"]);
        assert!(effective.contains("effective default"), "{effective}");
        let set = cli(&["network", "set", "netpol", "app", "--preset", "git-hosts"]);
        assert!(set.contains("generation 3"), "{set}");
        let allowed = cli(&[
            "network",
            "allow",
            "netpol",
            "app",
            "cli.test",
            "--id",
            "cli-allow",
            "--port",
            "443",
            "--comment",
            "cli proof",
        ]);
        assert!(allowed.contains("rule cli-allow"), "{allowed}");
        assert!(allowed.contains("generation 4"), "{allowed}");
        let denied = cli(&["network", "deny", "netpol", "app", "evil-cli.test"]);
        assert!(denied.contains("generation 5"), "{denied}");
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("cli-allow"), "{shown}");
        let removed = cli(&["network", "rule", "remove", "netpol", "app", "cli-allow"]);
        assert!(removed.contains("generation 6"), "{removed}");
        let mode = cli(&["network", "mode", "netpol", "app", "monitor"]);
        assert!(mode.contains("generation 7"), "{mode}");
        let drift = cli(&["network", "drift", "netpol", "app"]);
        assert!(drift.contains("no preset drift"), "{drift}");
        let presets = cli(&["network", "preset", "list"]);
        assert!(presets.contains("git-hosts v1"), "{presets}");
        let preset = cli(&["network", "preset", "show", "git-hosts"]);
        assert!(preset.contains("github.com"), "{preset}");

        // A TOML policy file sets through the same path with provenance.
        let file = state.join("cli-policy.toml");
        std::fs::write(
            &file,
            "mode = \"enforce\"\ndefault = \"deny\"\n\n[[rule]]\nid = \"cli-file\"\naction = \"allow\"\ndomains = [\"file.test\"]\n",
        )
        .expect("write policy file");
        let set = cli(&[
            "network",
            "set",
            "netpol",
            "app",
            "--file",
            file.to_str().expect("path"),
        ]);
        assert!(set.contains("generation 8"), "{set}");
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("cli-file"), "{shown}");
    }));
    fx.teardown(result);
}
