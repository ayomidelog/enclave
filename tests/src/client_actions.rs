use serde_json::json;

use super::*;

fn route(action: &str, params: Value) -> (String, String, Option<Value>, Adapt) {
    let (call, adapt) = route_action(action, &params).expect(action);
    (format!("{:?}", call.method), call.path, call.body, adapt)
}

#[test]
fn daemon_actions_map_to_daemon_routes() {
    assert_eq!(route("ping", json!({})).1, "/v1/daemon",);
    assert_eq!(route("ping", json!({})).3, Adapt::Ping);
    assert_eq!(route("daemon.health", json!({})).1, "/v1/daemon/health",);
    let (method, path, body, _) = route("daemon.doctor.repair", json!({}));
    assert_eq!((method.as_str(), path.as_str()), ("Post", "/v1/doctor"));
    assert_eq!(body, Some(json!({ "repair": true })));
    let (_, path, _, _) = route("shutdown", json!({}));
    assert_eq!(path, "/v1/daemon/stop");
}

#[test]
fn filters_travel_as_query_strings() {
    let (_, path, _, _) = route(
        "audit.list",
        json!({ "since": 12, "action": "workspace.exec", "operation_id": "op-1" }),
    );
    assert_eq!(
        path,
        "/v1/audit?since=12&action=workspace.exec&operation_id=op-1"
    );
    let (_, path, _, _) = route("audit.list", json!({}));
    assert_eq!(path, "/v1/audit");
    let (_, path, _, _) = route(
        "workspace.network.log",
        json!({ "sandbox": "s", "workspace": "w", "limit": 5 }),
    );
    assert_eq!(path, "/v1/sandboxes/s/workspaces/w/network/log?limit=5");
    let (_, path, _, _) = route(
        "workspace.snapshot.diff",
        json!({ "sandbox": "s", "workspace": "w", "from": "a", "to": "b" }),
    );
    assert_eq!(path, "/v1/sandboxes/s/workspaces/w/snapshots/diff?a=a&b=b");
    assert!(
        route_action(
            "workspace.snapshot.diff",
            &json!({ "sandbox": "s", "workspace": "w", "from": "a" }),
        )
        .is_err(),
        "a diff without both snapshots must fail"
    );
}

#[test]
fn workspace_list_without_a_sandbox_lists_the_host() {
    let (_, path, _, _) = route("workspace.list", json!({}));
    assert_eq!(path, "/v1/workspaces");
    let (_, path, _, _) = route("workspace.list", json!({ "sandbox": "s" }));
    assert_eq!(path, "/v1/sandboxes/s/workspaces");
}

#[test]
fn identity_accepts_every_legacy_param_spelling() {
    for params in [
        json!({ "sandbox": "s", "workspace": "w" }),
        json!({ "sandbox_id": "s", "workspace_id": "w" }),
        json!({ "sandbox_id": "s", "name": "w" }),
    ] {
        let (_, path, _, _) = route("workspace.status", params);
        assert_eq!(path, "/v1/sandboxes/s/workspaces/w/status");
    }
    assert!(route_action("workspace.status", &json!({})).is_err());
    assert!(route_action("sandbox.status", &json!({})).is_err());
}

#[test]
fn workspace_verbs_keep_their_params_in_the_body() {
    let params = json!({
        "sandbox": "s",
        "workspace": "w",
        "command": ["echo", "hi"],
        "cwd": "/home",
        "strict_cwd": true,
    });
    let (method, path, body, adapt) = route("workspace.exec", params.clone());
    assert_eq!(method, "Post");
    assert_eq!(path, "/v1/sandboxes/s/workspaces/w/exec");
    assert_eq!(body, Some(params));
    assert_eq!(adapt, Adapt::Exec);
}

#[test]
fn exec_responses_return_to_the_struct_shape() {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let data = json!({
        "exit_code": 3,
        "signal": null,
        "stdout_base64": engine.encode("out"),
        "stderr_base64": engine.encode("err"),
        "truncated": false,
        "duration_ms": 11,
        "effective_cwd": "/home",
        "job_id": null,
        "mount_ns": "mnt:[1]",
        "pid_ns": "pid:[2]",
        "background_job_id": null,
    });
    let back = adapt_response("workspace.exec", Adapt::Exec, &json!({}), data).expect("adapt");
    assert_eq!(
        back,
        json!({
            "exit_code": 3,
            "signal": null,
            "stdout": "out",
            "stderr": "err",
            "mount_ns": "mnt:[1]",
            "pid_ns": "pid:[2]",
            "job_id": null,
            "background_job_id": null,
        })
    );
    let background = adapt_response(
        "workspace.exec",
        Adapt::Exec,
        &json!({ "background": true }),
        json!({ "job_id": "job-1", "status": "running", "pid": 42, "exit_code": 0 }),
    )
    .expect("adapt");
    assert_eq!(
        background,
        json!({ "job_id": "job-1", "status": "running", "pid": 42 })
    );
}

#[test]
fn clone_unwraps_and_jobs_filter() {
    let (_, _, _, adapt) = route(
        "workspace.clone",
        json!({ "sandbox": "s", "workspace": "w", "names": ["c"] }),
    );
    let back = adapt_response(
        "workspace.clone",
        adapt,
        &json!({}),
        json!({ "cloned": [{ "name": "c" }] }),
    )
    .expect("adapt");
    assert_eq!(back, json!([{ "name": "c" }]));

    let jobs = json!([{ "id": "a" }, { "id": "b" }]);
    let back = adapt_response(
        "workspace.jobs.list",
        Adapt::JobFilter,
        &json!({ "job": "b" }),
        jobs.clone(),
    )
    .expect("adapt");
    assert_eq!(back, json!([{ "id": "b" }]));
    let back = adapt_response(
        "workspace.jobs.list",
        Adapt::JobFilter,
        &json!({}),
        jobs.clone(),
    )
    .expect("adapt");
    assert_eq!(back, jobs);
}

#[test]
fn names_in_paths_are_encoded() {
    let (_, path, _, _) = route(
        "workspace.status",
        json!({ "sandbox": "my box", "workspace": "w/1" }),
    );
    assert_eq!(path, "/v1/sandboxes/my%20box/workspaces/w%2F1/status");
}

#[test]
fn every_dispatched_action_has_a_route() {
    // Mirrors src/daemon/dispatch/action.rs. A new action must gain a table
    // entry (or a conscious decision recorded here) before the CLI can send it.
    let params = json!({
        "sandbox": "s",
        "sandbox_id": "s",
        "workspace": "w",
        "workspace_id": "w",
        "name": "n",
        "version": "v",
        "snapshot": "snap",
        "rule_id": "r",
        "from": "a",
        "to": "b",
    });
    for action in [
        "ping",
        "daemon.health",
        "daemon.doctor",
        "daemon.doctor.repair",
        "shutdown",
        "audit.list",
        "audit.verify",
        "policy.get",
        "policy.set_default",
        "policy.allow",
        "policy.deny",
        "policy.clear",
        "registry.repair",
        "plugin.list",
        "plugin.install",
        "plugin.enable",
        "plugin.disable",
        "plugin.logs",
        "plugin.permissions",
        "plugin.config.get",
        "plugin.config.set",
        "plugin.key.list",
        "plugin.key.remove",
        "template.build",
        "template.build_file",
        "template.list",
        "template.get",
        "template.instantiate",
        "template.remove",
        "template.export",
        "template.import",
        "template.fetch",
        "sandbox.create",
        "sandbox.update",
        "sandbox.resize",
        "sandbox.start",
        "sandbox.stop",
        "sandbox.pause",
        "sandbox.resume",
        "sandbox.destroy",
        "sandbox.remove",
        "sandbox.wipe",
        "sandbox.list",
        "sandbox.status",
        "sandbox.exec_setup",
        "sandbox.template.build",
        "sandbox.template.list",
        "sandbox.template.remove",
        "process.list",
        "workspace.list",
        "workspace.create",
        "workspace.destroy",
        "workspace.start",
        "workspace.start_many",
        "workspace.stop",
        "workspace.pause",
        "workspace.resume",
        "workspace.resize",
        "workspace.update",
        "workspace.update_auth",
        "workspace.remove",
        "workspace.wipe",
        "workspace.clone",
        "workspace.cp",
        "workspace.exec",
        "workspace.exec.cancel",
        "workspace.jobs.list",
        "workspace.logs",
        "workspace.network.get",
        "workspace.network.set",
        "workspace.network.summary",
        "workspace.network.log",
        "workspace.network.rules.add",
        "workspace.network.rules.remove",
        "workspace.network.mode",
        "workspace.port.list",
        "workspace.port.publish",
        "workspace.port.unpublish",
        "workspace.runtime",
        "workspace.snapshot",
        "workspace.snapshot.list",
        "workspace.restore",
        "workspace.snapshot.gc",
        "workspace.snapshot.delete",
        "workspace.snapshot.verify",
        "workspace.snapshot.diff",
        "workspace.snapshot.export",
        "workspace.snapshot.import",
        "workspace.status",
        "workspace.stats",
        "workspace.stats.list",
        "workspace.command.begin",
        "workspace.command.end",
    ] {
        assert!(
            route_action(action, &params).is_ok(),
            "{action} has no route"
        );
    }
    assert!(route_action("bogus.action", &params).is_err());
}
