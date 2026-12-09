use super::*;
use enclave_netd::record::RecordVerdict;
use enclave_netpolicy::policy::Mode;
use enclave_netpolicy::rule::Protocol;

fn record(name: &str, tier: Tier, verdict: RecordVerdict) -> DecisionRecord {
    let mut record = DecisionRecord::monitor_dns(
        name.to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    record.tier = tier;
    record.verdict = verdict;
    record.mode = Mode::Learn;
    record
}

#[test]
fn aggregate_counts_verdicts_and_t3_ports_only() {
    let mut t2 = record("a.test", Tier::T2, RecordVerdict::Allow);
    t2.answers = vec!["93.184.216.34".to_string(), "93.184.216.35".to_string()];
    t2.ts = "2026-01-01T00:00:01.000Z".to_string();
    let mut t3 = record("a.test", Tier::T3, RecordVerdict::WouldDeny);
    t3.dst_port = Some(443);
    t3.protocol = Some(Protocol::Tcp);
    t3.ts = "2026-01-01T00:00:02.000Z".to_string();
    let mut other = record("b.test", Tier::T2, RecordVerdict::Deny);
    other.ts = "2026-01-01T00:00:03.000Z".to_string();
    let mut nameless = record("x.test", Tier::T3, RecordVerdict::Allow);
    nameless.name = None;
    let aggregate = aggregate(&[t2, t3, other, nameless]);
    assert_eq!(aggregate.len(), 2);
    let a = &aggregate["a.test"];
    assert_eq!((a.hits, a.allowed, a.would_deny, a.denied), (2, 1, 1, 0));
    // T2's upstream 53 never pollutes destination ports.
    assert_eq!(a.ports.iter().collect::<Vec<_>>(), vec![&443]);
    assert_eq!(a.first_seen, "2026-01-01T00:00:01.000Z");
    assert_eq!(a.last_seen, "2026-01-01T00:00:02.000Z");
    assert_eq!(a.sample_ips.len(), 2);
    let b = &aggregate["b.test"];
    assert_eq!(b.denied, 1);
    assert!(b.ports.is_empty());
    let ordered = by_hits(&aggregate);
    assert_eq!(ordered[0].0, "a.test");
}

fn gen_options(verdict: GenerateVerdict, min_hits: u64) -> GenerateOptions<'static> {
    GenerateOptions {
        verdict,
        min_hits,
        top: 10,
        granularity: Granularity::Host,
        merge: None,
        exclude: &[],
    }
}

#[test]
fn generate_filters_sorts_and_slugs() {
    let mut hot = record("Hot.Test", Tier::T3, RecordVerdict::WouldDeny);
    hot.dst_port = Some(443);
    let cold = record("cold.test", Tier::T2, RecordVerdict::Allow);
    let aggregate = aggregate(&[hot.clone(), hot, cold]);
    let generated = generate(&aggregate, &gen_options(GenerateVerdict::Any, 2));
    assert_eq!(generated["names"], serde_json::json!(["Hot.Test"]));
    assert_eq!(generated["text"], serde_json::json!("Hot.Test\n"));
    assert_eq!(
        generated["rules"][0]["id"],
        serde_json::json!("learn-hot-test")
    );
    assert_eq!(generated["rules"][0]["ports"], serde_json::json!([443]));
    assert!(generated["rules"][0]["comment"]
        .as_str()
        .unwrap_or("")
        .contains("2 hits"));
    // Verdict filters count matching hits only.
    let allowed = generate(&aggregate, &gen_options(GenerateVerdict::Allow, 1));
    assert_eq!(allowed["names"], serde_json::json!(["cold.test"]));
    assert_eq!(allowed["rules"][0]["ports"], serde_json::json!([]));
    let denied = generate(&aggregate, &gen_options(GenerateVerdict::Deny, 1));
    assert_eq!(denied["names"], serde_json::json!([]));
    assert_eq!(denied["text"], serde_json::json!(""));
    assert!(GenerateVerdict::parse("bogus").is_none());
    assert_eq!(slug_id("a.b_c/d"), "learn-a-b-c-d");
}

#[test]
fn registrable_granularity_groups_by_domain() {
    let a = record("a.example.com", Tier::T3, RecordVerdict::Allow);
    let b = record("b.example.com", Tier::T3, RecordVerdict::Allow);
    let other = record("other.org", Tier::T3, RecordVerdict::Allow);
    let aggregate = aggregate(&[a, b, other]);
    let options = GenerateOptions {
        granularity: Granularity::RegistrableDomain,
        ..gen_options(GenerateVerdict::Any, 1)
    };
    let generated = generate(&aggregate, &options);
    assert_eq!(
        generated["names"],
        serde_json::json!(["**.example.com", "**.other.org"])
    );
    assert_eq!(
        generated["rules"][0]["domains"],
        serde_json::json!(["**.example.com"])
    );
    assert!(generated["rules"][0]["comment"]
        .as_str()
        .unwrap_or("")
        .contains("2 names"));
    assert!(Granularity::parse("bogus").is_none());
}

#[test]
fn merge_collapses_siblings_past_threshold() {
    let records = ["a.merge.test", "b.merge.test", "c.merge.test", "lone.test"]
        .map(|name| record(name, Tier::T3, RecordVerdict::Allow));
    let aggregate = aggregate(&records);
    let options = GenerateOptions {
        merge: Some(3),
        ..gen_options(GenerateVerdict::Any, 1)
    };
    let generated = generate(&aggregate, &options);
    assert_eq!(
        generated["names"],
        serde_json::json!(["*.merge.test", "lone.test"])
    );
    assert!(generated["rules"][0]["comment"]
        .as_str()
        .unwrap_or("")
        .contains("3 merged siblings"));
    // Below threshold every name stands alone.
    let options = GenerateOptions {
        merge: Some(4),
        ..gen_options(GenerateVerdict::Any, 1)
    };
    let generated = generate(&aggregate, &options);
    assert_eq!(generated["names"].as_array().unwrap().len(), 4);
}

#[test]
fn protected_answers_and_prefix_gaps_report_as_excluded() {
    let mut leaked = record("evil.test", Tier::T2, RecordVerdict::Allow);
    leaked.answers = vec!["169.254.169.254".to_string()];
    let plain = record("plain.test", Tier::T3, RecordVerdict::Allow);
    let aggregate = aggregate(&[leaked, plain]);
    let generated = generate(&aggregate, &gen_options(GenerateVerdict::Any, 1));
    assert_eq!(generated["names"], serde_json::json!(["plain.test"]));
    assert_eq!(
        generated["excluded"][0]["name"],
        serde_json::json!("evil.test")
    );
    assert!(generated["excluded"][0]["reason"]
        .as_str()
        .unwrap_or("")
        .contains("hardcoded-protection"));
    // Url-prefix without interception data reports instead of ruling.
    let options = GenerateOptions {
        granularity: Granularity::UrlPrefix,
        ..gen_options(GenerateVerdict::Any, 1)
    };
    let generated = generate(&aggregate, &options);
    assert_eq!(generated["names"], serde_json::json!([]));
    assert_eq!(generated["excluded"].as_array().unwrap().len(), 2);
}

#[test]
fn url_prefix_granularity_derives_path_rules() {
    let mut intercepted = record("github.com", Tier::T4, RecordVerdict::Allow);
    intercepted.url = Some("https://github.com/ayomidelog/enclave?a=b".to_string());
    intercepted.dst_port = Some(443);
    let aggregate = aggregate(&[intercepted]);
    let observed = &aggregate["github.com"];
    assert_eq!(
        observed.url_prefixes.iter().collect::<Vec<_>>(),
        vec!["https://github.com/ayomidelog/**"]
    );
    let options = GenerateOptions {
        granularity: Granularity::UrlPrefix,
        ..gen_options(GenerateVerdict::Any, 1)
    };
    let generated = generate(&aggregate, &options);
    assert_eq!(
        generated["rules"][0]["urls"],
        serde_json::json!(["https://github.com/ayomidelog/**"])
    );
}

#[test]
fn fragment_renders_reviewable_toml() {
    let hot = record("hot.test", Tier::T3, RecordVerdict::Allow);
    let aggregate = aggregate(&[hot]);
    let generated = generate(&aggregate, &gen_options(GenerateVerdict::Any, 1));
    let rules = generated["rules"].as_array().cloned().unwrap_or_default();
    let fragment = render_fragment(&rules);
    assert!(fragment.contains("[[rule]]"));
    assert!(fragment.contains("domains = [\"hot.test\"]"));
    assert!(fragment.contains("# learned: 1 hits"));
    // The fragment parses as a policy file.
    let parsed: enclave_netpolicy::policy_file::RawPolicyFile =
        toml::from_str(&fragment).expect("fragment parses");
    assert_eq!(parsed.rule.len(), 1);
    assert_eq!(parsed.rule[0].id.as_deref(), Some("learn-hot-test"));
}
