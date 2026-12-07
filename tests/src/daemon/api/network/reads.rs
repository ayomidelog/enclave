use super::*;

#[test]
fn log_lists_and_filters_entries() {
    let workspace = format!("log-ws-{}", std::process::id());
    log_fixture(&workspace);
    let dir = std::env::temp_dir();

    let listed = log(&dir, &log_query(&[("workspace", &workspace)])).expect("log");
    assert_eq!(listed["entries"].as_array().expect("entries").len(), 2);

    let denies = log(
        &dir,
        &log_query(&[("workspace", &workspace), ("verdict", "deny")]),
    )
    .expect("log");
    let denies = denies["entries"].as_array().expect("entries");
    assert_eq!(denies.len(), 1);
    assert_eq!(denies[0]["name"], json!("log-b.example"));

    let suffix = log(
        &dir,
        &log_query(&[("workspace", &workspace), ("name", "*.example")]),
    )
    .expect("log");
    assert_eq!(suffix["entries"].as_array().expect("entries").len(), 2);

    let error = log(&dir, &log_query(&[("verdict", "maybe")])).expect_err("bad verdict");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
}

#[test]
fn profiles_round_trip_and_guard() {
    let dir = std::env::temp_dir().join(format!("enclave-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let written = profile_write(
        &dir,
        "strict",
        &json!({
            "description": "test profile",
            "lists": [{"use": "ads@1", "action": "deny"}],
        }),
    )
    .expect("write");
    assert_eq!(written["lists"], json!(1));
    let catalog = profile_catalog(&dir).expect("catalog");
    assert_eq!(catalog["profiles"].as_array().expect("profiles").len(), 1);
    let shown = profile_show(&dir, "strict").expect("show");
    assert_eq!(shown["description"], json!("test profile"));
    assert_eq!(shown["lists"].as_array().expect("lists").len(), 1);
    profile_write(&dir, "../x", &json!({})).expect_err("traversal");
    profile_write(&dir, "bad", &json!({"lists": [{"use": "noversion"}]}))
        .expect_err("malformed ref");
    profile_show(&dir, "missing").expect_err("unknown");
    let deleted = profile_delete(&dir, "strict").expect("delete");
    assert_eq!(deleted["name"], json!("strict"));
    profile_delete(&dir, "strict").expect_err("gone");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn summary_aggregates_the_window() {
    let workspace = format!("sum-ws-{}", std::process::id());
    log_fixture(&workspace);
    let dir = std::env::temp_dir();
    let summarized = summary(&dir, &log_query(&[("workspace", &workspace)])).expect("summary");
    assert_eq!(summarized["total"], 2);
    assert_eq!(summarized["allowed"], 1);
    assert_eq!(summarized["denied"], 1);
    assert_eq!(summarized["top_names"].as_array().expect("names").len(), 2);
    assert_eq!(summarized["rules"][0]["rule_id"], json!("block-b"));
}

#[test]
fn project_layers_round_trip_per_project() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-proj-layer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let query: BTreeMap<String, String> = [("project".to_string(), "agents".to_string())]
        .into_iter()
        .collect();
    let shown = project_layer_show(&dir, &query).expect("shows");
    assert_eq!(shown, json!(null));
    let layer = json!({
        "ceiling": {"domains": ["**.example.com"]},
    });
    let stored = project_layer_set(&dir, &json!({ "layer": layer }), &query).expect("stores");
    assert_eq!(stored["generation"], json!(1));
    let shown = project_layer_show(&dir, &query).expect("shows");
    assert_eq!(shown["generation"], json!(1));
    let cleared = project_layer_clear(&dir, &query).expect("clears");
    assert_eq!(cleared["cleared"], json!(true));
    let shown = project_layer_show(&dir, &query).expect("shows");
    assert_eq!(shown, json!(null));
    project_layer_set(&dir, &json!({}), &query).expect_err("missing layer refuses");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_aggregates_windows_as_json_and_csv() {
    use std::collections::BTreeMap;
    let workspace = format!("learn-report-{}", std::process::id());
    learn_fixture(&workspace);
    let dir = std::env::temp_dir();
    let query: BTreeMap<String, String> = [("workspace".to_string(), workspace.clone())]
        .into_iter()
        .collect();
    let reported = report(&dir, &query).expect("reports");
    assert_eq!(reported["total"], json!(3));
    assert_eq!(reported["workspace"], json!(workspace));
    assert!(reported["window"]["records"].as_u64().unwrap_or(0) >= 3);
    // A future window is empty; bad bounds refuse.
    let future: BTreeMap<String, String> = [
        ("workspace".to_string(), workspace.clone()),
        ("since".to_string(), "2999-01-01T00:00:00Z".to_string()),
    ]
    .into_iter()
    .collect();
    let empty = report(&dir, &future).expect("reports");
    assert_eq!(empty["total"], json!(0));
    let bad: BTreeMap<String, String> = [("since".to_string(), "not-a-time".to_string())]
        .into_iter()
        .collect();
    report(&dir, &bad).expect_err("bad since refuses");
    let csv = report_csv(&dir, &query).expect("csv");
    let text = String::from_utf8(csv).expect("utf8");
    assert!(text.starts_with("# window"), "{text}");
    assert!(text.contains("kind,name,count,allowed,denied,bytes_out,bytes_in"));
    assert!(text.contains("name,learn-a.example,2,"));
}

#[test]
fn presets_catalog_and_show_serve_shipped_bundles() {
    let catalog = preset_catalog();
    let presets = catalog["presets"].as_array().expect("presets");
    assert!(presets.len() >= 8);
    assert!(presets
        .iter()
        .any(|preset| preset["name"] == json!("internet-blocklists")));
    let shown = preset_show("package-registries").expect("shows");
    assert_eq!(shown["version"], json!(1));
    assert!(shown["policy"]["layers"]["workspace"]["rules"]
        .as_array()
        .map(|rules| !rules.is_empty())
        .unwrap_or(false));
    preset_show("nope").expect_err("unknown preset 404s");
}

#[test]
fn feed_catalog_lists_only_feed_backed_lists() {
    let dir = std::env::temp_dir().join(format!("enclave-feeds-cat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    list_create(
        &dir,
        &json!({
            "name": "fed",
            "format": "plain",
            "text": "a.test\n",
            "feed": {
                "url": "https://lists.example.org/ads.txt",
                "channel": "stable",
                "refresh_secs": 3600,
                "format": "plain",
            },
        }),
    )
    .expect("feed-backed");
    list_create(
        &dir,
        &json!({"name": "manual", "format": "plain", "text": "b.test\n"}),
    )
    .expect("manual");
    let catalog = feed_catalog(&dir).expect("catalog");
    let feeds = catalog["feeds"].as_array().expect("feeds");
    assert_eq!(feeds.len(), 1);
    assert_eq!(feeds[0]["list"], json!("fed"));
    assert_eq!(
        feeds[0]["feed"]["url"],
        json!("https://lists.example.org/ads.txt")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
