use super::*;

#[test]
fn template_layer_merges_pinned_and_reports_drift() {
    let (state, workspace_path) = fixture_with_template("tmpl");
    // Pin the workspace to the template version.
    let reference = {
        let manifest: crate::workspace::TemplateManifest = serde_json::from_str(
            &std::fs::read_to_string(
                state
                    .join("templates")
                    .join("base")
                    .join("1.0.0")
                    .join("manifest.json"),
            )
            .expect("read"),
        )
        .expect("parse");
        crate::workspace::TemplateRef {
            name: "base".to_string(),
            version: "1.0.0".to_string(),
            digest: crate::workspace::manifest_digest(&manifest),
        }
    };
    crate::registry::with_registry_mut(&state, |registry| {
        let workspace = registry
            .sandboxes
            .get_mut("sb-d3")
            .and_then(|sandbox| sandbox.workspaces.get_mut("ws-d3"))
            .expect("fixture workspace");
        workspace.template = Some(reference);
        Ok(())
    })
    .expect("pin template");
    // The pinned deny merges: the workspace allows evil.test, but
    // the template layer denies it at decision time.
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["evil.test"], &[])],
    );
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("stores");
    let explained = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "evil.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(explained["decision"]["verdict"], serde_json::json!("deny"));
    assert_eq!(
        explained["decision"]["terminal"]["layer"],
        serde_json::json!("template")
    );
    // No drift while pinned is newest and intact.
    let metadata = crate::workspace::workspace_metadata(&state, "sb", "ws").expect("metadata");
    let drift = template_network_drift(&state, &metadata);
    assert_eq!(drift["drifted"], serde_json::json!(false));
    assert_eq!(drift["digest_moved"], serde_json::json!(false));
    // A newer template version drifts (but never merges silently).
    let dir = state.join("templates").join("base").join("1.1.0");
    std::fs::create_dir_all(&dir).expect("template dir");
    let manifest = template_manifest("base", "1.1.0", None);
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).expect("json"),
    )
    .expect("manifest");
    let metadata = crate::workspace::workspace_metadata(&state, "sb", "ws").expect("metadata");
    let drift = template_network_drift(&state, &metadata);
    assert_eq!(drift["drifted"], serde_json::json!(true));
    assert_eq!(drift["latest"], serde_json::json!("1.1.0"));
    let _ = std::fs::remove_dir_all(&state);
    let _ = workspace_path;
}
