use super::*;

#[test]
fn create_rejects_builtin_names() {
    let dir = std::env::temp_dir().join(format!("enclave-lists-builtin-{}", std::process::id()));
    for name in ["doh-endpoints", "doh-networks"] {
        let error = list_create(
            &dir,
            &json!({"name": name, "format": "plain", "text": "evil.test\n"}),
        )
        .expect_err("builtin create refuses");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.message.contains("built-in"), "{}", error.message);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lists_crud_round_trips_versions_entries_and_channels() {
    let dir = std::env::temp_dir().join(format!("enclave-lists-crud-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let created = list_create(
        &dir,
        &json!({"name": "team", "format": "plain", "text": "a.test\nb.test\n"}),
    )
    .expect("create");
    assert_eq!(created["version"], json!("1"));
    assert_eq!(created["entries"], json!(2));
    let catalog = list_catalog(&dir).expect("catalog");
    let lists = catalog["lists"].as_array().expect("lists");
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0]["name"], json!("team"));
    assert_eq!(lists[0]["entries"], json!(2));
    let shown = list_show(&dir, "team").expect("show");
    assert_eq!(shown["format"], json!("plain"));
    assert_eq!(shown["versions"].as_array().expect("versions").len(), 1);
    // Full-text versions stage without moving channels.
    let second = list_version(&dir, "team", &json!({"text": "a.test\n"})).expect("version");
    assert_eq!(second["version"], json!("2"));
    let shown = list_show(&dir, "team").expect("show");
    assert!(shown["channels"].as_object().expect("channels").is_empty());
    // Incremental entries merge from the latest source.
    let third = list_entries(
        &dir,
        "team",
        &json!({"add": ["c.test"], "remove": ["a.test"]}),
    )
    .expect("entries");
    assert_eq!(third["version"], json!("3"));
    assert_eq!(third["added"], json!(1));
    assert_eq!(third["removed"], json!(1));
    let source = crate::network::lists::read_source(&dir, "team", "3").expect("source");
    assert_eq!(source, "c.test\n");
    // Channels move explicitly and report the new target.
    let moved =
        list_channel(&dir, "team", &json!({"channel": "stable", "version": "3"})).expect("channel");
    assert_eq!(moved["version"], json!("3"));
    // Unpinned, unchanneled versions drop singly.
    list_delete_version(&dir, "team", "2").expect("delete version");
    let shown = list_show(&dir, "team").expect("show");
    assert_eq!(shown["versions"].as_array().expect("versions").len(), 2);
    // The channel target refuses; the list drops whole when free.
    list_delete_version(&dir, "team", "3").expect_err("channel target");
    let deleted = list_delete(&dir, "team").expect("delete");
    assert_eq!(deleted["deleted_versions"], json!(2));
    assert!(list_catalog(&dir).expect("catalog")["lists"]
        .as_array()
        .expect("lists")
        .is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lists_updates_guard_formats_builtins_and_names() {
    let dir = std::env::temp_dir().join(format!("enclave-lists-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    list_create(
        &dir,
        &json!({"name": "jsoned", "format": "json", "text": "[{\"domain\": \"a.test\"}]"}),
    )
    .expect("create json");
    let error =
        list_entries(&dir, "jsoned", &json!({"add": ["b.test"]})).expect_err("json patch refuses");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
    list_version(&dir, "missing", &json!({"text": "a.test\n"})).expect_err("unknown list");
    list_channel(
        &dir,
        "doh-endpoints",
        &json!({"channel": "stable", "version": "1"}),
    )
    .expect_err("builtin channel");
    list_delete(&dir, "doh-networks").expect_err("builtin delete");
    list_delete_version(&dir, "doh-endpoints", "1").expect_err("builtin version");
    list_show(&dir, "../escape").expect_err("traversal");
    list_delete(&dir, "../escape").expect_err("traversal delete");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_diff_reports_added_and_removed_entries() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-list-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    list_create(
        &dir,
        &json!({"name": "team", "format": "plain", "text": "a.test\nb.test\n"}),
    )
    .expect("v1");
    list_create(
        &dir,
        &json!({"name": "team", "format": "plain", "text": "b.test\nc.test\n"}),
    )
    .expect("v2");
    let query: BTreeMap<String, String> = [
        ("from".to_string(), "1".to_string()),
        ("to".to_string(), "2".to_string()),
    ]
    .into_iter()
    .collect();
    let diff = list_diff(&dir, "team", &query).expect("diffs");
    assert_eq!(diff["added"], json!(["c.test"]));
    assert_eq!(diff["removed"], json!(["a.test"]));
    assert_eq!(diff["added_truncated"], json!(false));
    let bad_query: BTreeMap<String, String> = [
        ("from".to_string(), "1".to_string()),
        ("to".to_string(), "9".to_string()),
    ]
    .into_iter()
    .collect();
    let error = list_diff(&dir, "team", &bad_query).expect_err("unknown version fails");
    assert_eq!(error.code, ErrorCode::NetworkListNotFound);
    let _ = std::fs::remove_dir_all(&dir);
}
