use serde_json::json;

use super::*;

fn status() -> Value {
    json!({
        "status": "running",
        "keep_running": true,
        "clear_tmp_on_restart": false,
        "idle_stop_after_secs": 600,
        "destroy_after_secs": null,
        "limits": {
            "memory_bytes": 1073741824u64,
            "disk_bytes": null,
            "max_processes": 256,
            "cpu_percent": 100.0,
        },
    })
}

fn fields() -> Vec<(&'static str, &'static str, Unit)> {
    vec![
        ("memory_mb", "memory_bytes", Unit::Megabytes),
        ("max_procs", "max_processes", Unit::Raw),
        ("cpu_percent", "cpu_percent", Unit::Raw),
        ("keep_running", "keep_running", Unit::Bool),
        ("idle_stop_after_secs", "idle_stop_after_secs", Unit::Raw),
        ("clear_tmp_on_restart", "clear_tmp_on_restart", Unit::Bool),
    ]
}

#[test]
fn diffs_report_from_and_to_in_request_units() {
    let requested = Map::from_iter([
        ("memory_mb".to_string(), json!(2048)),
        ("max_procs".to_string(), json!(256)),
        ("keep_running".to_string(), json!(false)),
    ]);
    let fields = fields();
    let pending = scalar_diffs(&requested, &status(), &fields);
    assert_eq!(
        pending,
        vec![
            ("memory_mb", json!(1024), json!(2048)),
            ("keep_running", json!(true), json!(false)),
        ]
    );
}

#[test]
fn diffs_treat_null_as_clear_and_skip_unchanged() {
    let requested = Map::from_iter([
        ("memory_mb".to_string(), Value::Null),
        ("idle_stop_after_secs".to_string(), json!(600)),
        ("clear_tmp_on_restart".to_string(), Value::Null),
    ]);
    let fields = fields();
    let pending = scalar_diffs(&requested, &status(), &fields);
    assert_eq!(pending, vec![("memory_mb", json!(1024), Value::Null),]);
}

#[test]
fn flattened_requests_merge_limit_and_lifecycle_groups() {
    let body = json!({
        "limits": {"memory_mb": 512},
        "lifecycle": {"keep_running": true},
        "start": false,
    });
    let flat = flattened_map(&body);
    assert_eq!(flat.get("memory_mb"), Some(&json!(512)));
    assert_eq!(flat.get("keep_running"), Some(&json!(true)));
    assert_eq!(flat.get("start"), Some(&json!(false)));
    assert!(!flat.contains_key("limits"));
}

#[test]
fn wait_spec_accepts_bools_and_sdk_objects() {
    assert_eq!(wait_spec(None, true), None);
    assert_eq!(wait_spec(Some(&json!(false)), true), None);
    assert_eq!(
        wait_spec(Some(&json!(true)), true),
        Some(("running".to_string(), Duration::from_secs(30)))
    );
    assert_eq!(
        wait_spec(Some(&json!(true)), false),
        Some(("stopped".to_string(), Duration::from_secs(30)))
    );
    assert_eq!(
        wait_spec(
            Some(&json!({"condition": "running", "timeout_ms": 5000})),
            true
        ),
        Some(("running".to_string(), Duration::from_millis(5000)))
    );
    assert_eq!(
        wait_spec(Some(&json!({})), false),
        Some(("stopped".to_string(), Duration::from_millis(30_000)))
    );
    assert_eq!(wait_spec(Some(&json!("running")), true), None);
}
