use super::*;

use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::rule::Protocol;

const POLICY: &str = r#"{
  "layers": {
    "workspace": {
      "default": "deny",
      "rules": [
        {"id": "npm", "action": "allow", "domains": ["registry.npmjs.org"], "ports": [443]}
      ]
    }
  },
  "mode": "enforce",
  "enforcement": "sni"
}"#;

fn policy_value() -> Value {
    serde_json::from_str(POLICY).expect("fixture policy parses")
}

fn wrapped_policy() -> Value {
    json!({ "policy": policy_value() })
}

#[test]
fn validate_accepts_a_sound_policy() {
    let response = validate(&std::env::temp_dir(), &wrapped_policy()).expect("validate succeeds");
    assert_eq!(response["valid"], json!(true));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
    assert_eq!(
        response["report"]["rules"].as_array().expect("rules").len(),
        1
    );
    assert_eq!(response["report"]["rules"][0]["id"], json!("npm"));
}

#[test]
fn validate_accepts_a_bare_bundle() {
    let response = validate(&std::env::temp_dir(), &policy_value()).expect("bare bundle validates");
    assert_eq!(response["valid"], json!(true));
}

#[test]
fn validate_reports_a_broken_policy_instead_of_erroring() {
    let mut policy = policy_value();
    policy["layers"]["workspace"]["rules"][0]["domains"] = json!(["sub*.example.com"]);
    let response =
        validate(&std::env::temp_dir(), &json!({ "policy": policy })).expect("validate reports");
    assert_eq!(response["valid"], json!(false));
    assert!(response["report"].is_null());
    let diagnostics = response["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["severity"], json!("error"));
    assert_eq!(diagnostics[0]["code"], json!("policy_invalid"));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
}

#[test]
fn validate_reports_an_unparseable_policy() {
    let response = validate(
        &std::env::temp_dir(),
        &json!({ "policy": { "mode": "enforce" } }),
    )
    .expect("validate reports");
    assert_eq!(response["valid"], json!(false));
    assert_eq!(response["diagnostics"][0]["code"], json!("policy_parse"));
}

#[test]
fn validate_rejects_a_non_object_body() {
    let error =
        validate(&std::env::temp_dir(), &json!("just a string")).expect_err("string body rejected");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
}

#[test]
fn failure_digests_are_stable() {
    let body = json!({ "policy": { "mode": "enforce" } });
    let first = validate(&std::env::temp_dir(), &body).expect("first")["policy_digest"].clone();
    let second = validate(&std::env::temp_dir(), &body).expect("second")["policy_digest"].clone();
    assert_eq!(first, second);
}

#[test]
fn validate_merges_the_stored_system_layer_like_apply() {
    use enclave_netpolicy::policy::RawLayerDocument;
    let dir = std::env::temp_dir().join(format!("enclave-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Without governance the wide rule validates; with a stored
    // ceiling it reports the breach with details, as apply would.
    let wide = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [{"id": "wide", "action": "allow", "domains": ["**.other.org"]}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": wide })).expect("bare bundle validates");
    assert_eq!(response["valid"], json!(true));
    let layer: RawLayerDocument = serde_json::from_value(json!({
        "ceiling": {"domains": ["**.example.com"]},
    }))
    .expect("ceiling layer parses");
    crate::network::layers::store_system(&dir, layer).expect("stores system layer");
    let response = validate(&dir, &json!({ "policy": wide })).expect("breach reports");
    assert_eq!(response["valid"], json!(false));
    assert_eq!(
        response["details"]["exceeds_ceiling"],
        json!({"layer": "workspace", "rule": "wide", "ceiling": "system"})
    );
    let narrow = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [{"id": "narrow", "action": "allow", "domains": ["a.example.com"]}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": narrow })).expect("fitting validates");
    assert_eq!(response["valid"], json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_rejects_unresolvable_list_pins_like_apply() {
    let dir = std::env::temp_dir().join(format!("enclave-validate-lists-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let policy = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [],
                "lists": [{"reference": "no-such-list@stable", "action": "deny"}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": policy })).expect("pin failure reports");
    assert_eq!(response["valid"], json!(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explain_allows_a_listed_domain() {
    let response = explain(&json!({
        "policy": policy_value(),
        "target": "registry.npmjs.org",
        "port": 443,
    }))
    .expect("explain succeeds");
    assert_eq!(response["decision"]["verdict"], json!("allow"));
    assert_eq!(response["decision"]["tier"], json!("T2"));
    assert_eq!(response["decision"]["terminal"]["rule_id"], json!("npm"));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
}

#[test]
fn explain_denies_through_the_default() {
    let response = explain(&json!({
        "policy": policy_value(),
        "target": "evil.example.com",
        "port": 443,
    }))
    .expect("explain succeeds");
    assert_eq!(response["decision"]["verdict"], json!("deny"));
    assert_eq!(
        response["decision"]["terminal"]["rule_id"],
        json!("default")
    );
}

#[test]
fn explain_matches_validate_on_policy_digest() {
    let validated = validate(&std::env::temp_dir(), &wrapped_policy()).expect("validate");
    let explained = explain(&json!({
        "policy": policy_value(),
        "target": "registry.npmjs.org",
    }))
    .expect("explain");
    assert_eq!(validated["policy_digest"], explained["policy_digest"]);
}

#[test]
fn explain_rejects_an_invalid_policy() {
    let mut policy = policy_value();
    policy["layers"]["workspace"]["rules"][0]["domains"] = json!(["sub*.example.com"]);
    let error = explain(&json!({ "policy": policy, "target": "example.com" }))
        .expect_err("invalid policy rejected");
    assert_eq!(error.code, ErrorCode::NetworkPolicyInvalid);
}

#[test]
fn explain_reports_ceiling_breaches_in_details() {
    let policy: Value = serde_json::from_str(
        r#"{
      "layers": {
        "system": {"ceiling": {"domains": ["**.example.com"]}},
        "workspace": {
          "default": "deny",
          "rules": [{"id": "wide", "action": "allow", "domains": ["**.other.org"]}]
        }
      },
      "mode": "enforce",
      "enforcement": "sni"
    }"#,
    )
    .expect("ceiling policy parses");
    let error = explain(&json!({ "policy": policy, "target": "x.other.org" }))
        .expect_err("ceiling breach rejected");
    assert_eq!(error.code, ErrorCode::NetworkPolicyInvalid);
    assert_eq!(
        error.details["exceeds_ceiling"],
        json!({"layer": "workspace", "rule": "wide", "ceiling": "system"})
    );
}

#[test]
fn explain_validates_request_fields() {
    let missing_target = explain(&wrapped_policy()).expect_err("target required");
    assert_eq!(missing_target.code, ErrorCode::InvalidArgument);

    let bad_tier = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "tier": "t9",
    }))
    .expect_err("tier validated");
    assert_eq!(bad_tier.code, ErrorCode::InvalidArgument);

    let bad_port = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "port": 70_000,
    }))
    .expect_err("port validated");
    assert_eq!(bad_port.code, ErrorCode::InvalidArgument);

    let bad_ip = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "ip": "not-an-ip",
    }))
    .expect_err("ip validated");
    assert_eq!(bad_ip.code, ErrorCode::InvalidArgument);

    let bad_target = explain(&json!({
        "policy": policy_value(),
        "target": "https://",
    }))
    .expect_err("target validated");
    assert_eq!(bad_target.code, ErrorCode::InvalidArgument);
}

#[test]
fn explain_evaluates_url_targets_at_t4() {
    let policy: Value = serde_json::from_str(
        r#"{
      "layers": {
        "workspace": {
          "default": "deny",
          "rules": [{
            "id": "gh-org",
            "action": "allow",
            "urls": ["https://github.com/ayomidelog/**"],
            "methods": ["GET"]
          }]
        }
      },
      "mode": "enforce",
      "enforcement": "sni"
    }"#,
    )
    .expect("URL policy parses");
    let allowed = explain(&json!({
        "policy": policy.clone(),
        "target": "https://github.com/ayomidelog/enclave",
        "method": "GET",
    }))
    .expect("explain succeeds");
    assert_eq!(allowed["decision"]["verdict"], json!("allow"));
    assert_eq!(allowed["decision"]["tier"], json!("T4"));

    let denied = explain(&json!({
        "policy": policy,
        "target": "https://github.com/someone-else/repo",
        "method": "GET",
    }))
    .expect("explain succeeds");
    assert_eq!(denied["decision"]["verdict"], json!("deny"));
}

fn log_fixture(workspace: &str) {
    // The singleton store is shared across tests in this binary; unique
    // workspace names isolate each test's window.
    let dir = std::env::temp_dir();
    let mut allow = DecisionRecord::monitor_dns(
        "log-a.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    allow.workspace = Some(workspace.to_string());
    let mut deny = DecisionRecord::monitor_dns(
        "log-b.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    deny.workspace = Some(workspace.to_string());
    deny.verdict = RecordVerdict::Deny;
    deny.rule_id = Some("block-b".to_string());
    decision_log::ingest(&dir, allow).expect("ingest");
    decision_log::ingest(&dir, deny).expect("ingest");
}

fn log_query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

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

fn learn_fixture(workspace: &str) {
    // Unique workspace isolates from the shared singleton store.
    use enclave_netpolicy::decide::Tier;
    let dir = std::env::temp_dir();
    for _ in 0..2 {
        let mut allow = DecisionRecord::monitor_dns(
            "learn-a.example".to_string(),
            1,
            "10.200.0.10".parse().unwrap(),
            Protocol::Udp,
            "1.1.1.1:53".parse().unwrap(),
        );
        allow.workspace = Some(workspace.to_string());
        allow.answers = vec!["93.184.216.34".to_string()];
        decision_log::ingest(&dir, allow).expect("ingest");
    }
    let mut would = DecisionRecord::monitor_dns(
        "learn-b.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    would.workspace = Some(workspace.to_string());
    would.tier = Tier::T3;
    would.verdict = RecordVerdict::WouldDeny;
    would.dst_port = Some(443);
    decision_log::ingest(&dir, would).expect("ingest");
}

#[test]
fn learn_show_aggregates_a_workspace() {
    let workspace = format!("learn-show-{}", std::process::id());
    learn_fixture(&workspace);
    let dir = std::env::temp_dir();
    let shown = learn_show(&dir, &log_query(&[("workspace", &workspace)])).expect("show");
    assert_eq!(shown["workspace"], json!(workspace));
    assert_eq!(shown["total_names"], json!(2));
    assert_eq!(shown["total_hits"], json!(3));
    let names = shown["names"].as_array().expect("names");
    assert_eq!(names[0]["name"], json!("learn-a.example"));
    assert_eq!(names[0]["hits"], json!(2));
    assert_eq!(names[0]["sample_ips"], json!(["93.184.216.34"]));
    assert_eq!(names[1]["would_deny"], json!(1));
    assert_eq!(names[1]["ports"], json!([443]));
    learn_show(&dir, &log_query(&[])).expect_err("workspace required");
}

#[test]
fn learn_generate_filters_and_suggests() {
    let workspace = format!("learn-gen-{}", std::process::id());
    learn_fixture(&workspace);
    let dir = std::env::temp_dir();
    let generated = learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("verdict", "would_deny")]),
    )
    .expect("generate");
    assert_eq!(generated["names"], json!(["learn-b.example"]));
    assert_eq!(generated["text"], json!("learn-b.example\n"));
    assert_eq!(generated["rules"][0]["id"], json!("learn-learn-b-example"));
    assert_eq!(generated["rules"][0]["ports"], json!([443]));
    let empty = learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("min_hits", "9")]),
    )
    .expect("generate");
    assert_eq!(empty["names"], json!([]));
    learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("verdict", "bogus")]),
    )
    .expect_err("bad verdict");
    let grouped = learn_generate(
        &dir,
        &log_query(&[
            ("workspace", &workspace),
            ("granularity", "registrable-domain"),
            ("merge", "2"),
        ]),
    )
    .expect("generate");
    assert_eq!(grouped["granularity"], json!("registrable-domain"));
    learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("granularity", "bogus")]),
    )
    .expect_err("bad granularity");
    learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("merge", "bogus")]),
    )
    .expect_err("bad merge");
    learn_generate(
        &dir,
        &log_query(&[("workspace", &workspace), ("exclude", "no-such-list")]),
    )
    .expect_err("unknown exclusion list fails closed");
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
fn ca_show_provisions_pem_with_fingerprint() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-show-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert_path, _) = enclave_ca::ensure_ca(&dir).expect("ca");
    let shown = ca_show(&dir, &BTreeMap::new()).expect("ca shows");
    let pem = shown["certificate_pem"].as_str().expect("pem");
    assert_eq!(
        pem,
        std::fs::read_to_string(&cert_path)
            .expect("read ca")
            .as_str()
    );
    let sha256 = shown["sha256"].as_str().expect("fingerprint");
    assert_eq!(sha256.len(), 64);
    // The fingerprint recomputes over the DER bytes.
    let mut cursor = std::io::BufReader::new(pem.as_bytes());
    let der: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .expect("parse");
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let mut recomputed = String::with_capacity(64);
    for byte in Sha256::digest(der[0].as_ref()) {
        write!(recomputed, "{byte:02x}").expect("hex push");
    }
    assert_eq!(sha256, recomputed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_show_without_a_ca_fails_closed() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-miss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let error = ca_show(&dir, &BTreeMap::new()).expect_err("missing ca must fail");
    assert_eq!(
        error.code,
        enclave_protocol::ErrorCode::NetworkCaUnavailable
    );
    let _ = std::fs::remove_dir_all(&dir);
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
fn ca_status_reports_validity_issuer_and_attachments() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let unprovisioned = ca_status(&dir, &BTreeMap::new()).expect("status without ca");
    assert_eq!(unprovisioned["provisioned"], json!(false));
    assert_eq!(unprovisioned["attached"], json!([]));
    enclave_ca::ensure_ca(&dir).expect("ca");
    let status = ca_status(&dir, &BTreeMap::new()).expect("status");
    assert_eq!(status["provisioned"], json!(true));
    assert_eq!(status["subject"], json!("Enclave Local CA"));
    assert!(status["days_left"].as_i64().unwrap_or(0) > 300);
    assert!(status["not_after"].as_i64().unwrap_or(0) > status["not_before"].as_i64().unwrap_or(0));
    assert_eq!(status["issuer_present"], json!(false));
    assert_eq!(
        status["trust"]["not_covered"],
        json!(["java-keystore", "python-certifi"])
    );
    let _ = std::fs::remove_dir_all(&dir);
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
