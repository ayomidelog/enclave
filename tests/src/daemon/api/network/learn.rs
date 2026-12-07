use super::*;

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
