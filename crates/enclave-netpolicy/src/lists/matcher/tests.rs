use super::super::super::name::normalize_name;
use super::super::super::url::RequestUrl;
use super::super::parse::{parse, ListFormat};
use super::*;

fn snapshot(text: &str) -> Snapshot {
    let parsed = parse(ListFormat::Plain, text, true).expect("parses");
    Snapshot::build(&parsed.entries).expect("builds")
}

fn annotated(kind: EntryKind, categories: Vec<String>, expires_at: Option<&str>) -> ParsedEntry {
    ParsedEntry {
        kind,
        source_text: String::new(),
        categories,
        source: None,
        expires_at: expires_at.map(str::to_string),
    }
}

#[test]
fn expiry_applies_to_every_entry_kind() {
    use super::super::super::cidr::CidrRule;
    let entries = vec![
        annotated(
            EntryKind::Url(UrlPattern::parse("https://old.test/gone").expect("pattern")),
            Vec::new(),
            Some("2001-01-01T00:00:00Z"),
        ),
        annotated(
            EntryKind::Url(UrlPattern::parse("https://new.test/kept").expect("pattern")),
            Vec::new(),
            Some("2999-01-01T00:00:00Z"),
        ),
        annotated(
            EntryKind::Cidr(CidrRule::parse("198.51.100.0/24").expect("cidr")),
            Vec::new(),
            Some("2001-01-01T00:00:00Z"),
        ),
        annotated(
            EntryKind::Cidr(CidrRule::parse("203.0.113.0/24").expect("cidr")),
            Vec::new(),
            Some("2999-01-01T00:00:00Z"),
        ),
    ];
    let snap = Snapshot::build(&entries).expect("builds");
    assert!(!snap.matches_url(
        &RequestUrl::parse("https://old.test/gone").expect("url"),
        None,
        false,
    ));
    assert!(snap.matches_url(
        &RequestUrl::parse("https://new.test/kept").expect("url"),
        None,
        false,
    ));
    assert!(!snap.matches_ip("198.51.100.9".parse().unwrap(), None));
    assert!(snap.matches_ip("203.0.113.9".parse().unwrap(), None));
}

#[test]
fn v4_mapped_ipv6_cannot_dodge_listed_v4() {
    use super::super::super::cidr::CidrRule;
    let snap = Snapshot::build(&[annotated(
        EntryKind::Cidr(CidrRule::parse("1.2.3.4/32").expect("cidr")),
        Vec::new(),
        None,
    )])
    .expect("builds");
    assert!(snap.matches_ip("1.2.3.4".parse().unwrap(), None));
    assert!(snap.matches_ip("::ffff:1.2.3.4".parse().unwrap(), None));
}

#[test]
fn duplicate_expiry_keeps_the_earliest() {
    let snap = Snapshot::build(&[
        annotated(
            EntryKind::Name(DomainPattern::parse("*.dup.test").expect("pattern")),
            Vec::new(),
            Some("2999-06-01T00:00:00Z"),
        ),
        annotated(
            EntryKind::Name(DomainPattern::parse("*.dup.test").expect("pattern")),
            Vec::new(),
            Some("2999-01-01T00:00:00Z"),
        ),
    ])
    .expect("builds");
    let until = snap.keyed_expiry["w:dup.test"];
    let expected = chrono::DateTime::parse_from_rfc3339("2999-01-01T00:00:00Z")
        .expect("parse")
        .timestamp()
        .max(0) as u64;
    assert_eq!(until, expected);
}

#[test]
fn exact_names_match_case_insensitively() {
    let snap = snapshot("Example.COM\n");
    assert!(snap.matches_name(&normalize_name("example.com").unwrap(), None));
    assert!(snap.matches_name(&normalize_name("EXAMPLE.com").unwrap(), None));
    assert!(!snap.matches_name(&normalize_name("www.example.com").unwrap(), None));
    assert!(!snap.matches_name(&normalize_name("other.test").unwrap(), None));
}

#[test]
fn wildcard_kinds_split_apex_and_subdomains() {
    let parsed = parse(ListFormat::Wildcard, "*.sub.test\n**.apex.test\n", true).expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    assert!(snap.matches_name(&normalize_name("a.sub.test").unwrap(), None));
    assert!(!snap.matches_name(&normalize_name("sub.test").unwrap(), None));
    assert!(snap.matches_name(&normalize_name("apex.test").unwrap(), None));
    assert!(snap.matches_name(&normalize_name("deep.a.apex.test").unwrap(), None));
    // Label boundaries hold: no partial-label spill.
    assert!(!snap.matches_name(&normalize_name("notsub.test").unwrap(), None));
    assert!(!snap.matches_name(&normalize_name("sub.test.evil.test").unwrap(), None));
}

#[test]
fn categories_filter_and_unknown_selects_nothing() {
    let parsed = parse(
        ListFormat::Json,
        r#"[
            {"domain": "a.test", "category": "ads"},
            {"domain": "b.test", "category": "malware"},
            {"domain": "c.test"}
        ]"#,
        true,
    )
    .expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    let ads = snap.selection_mask(&["ads".to_string()]);
    let both = snap.selection_mask(&["ads".to_string(), "malware".to_string()]);
    let unknown = snap.selection_mask(&["nope".to_string()]);
    assert!(snap.matches_name(&normalize_name("a.test").unwrap(), ads));
    assert!(!snap.matches_name(&normalize_name("b.test").unwrap(), ads));
    assert!(!snap.matches_name(&normalize_name("c.test").unwrap(), ads));
    assert!(snap.matches_name(&normalize_name("b.test").unwrap(), both));
    assert!(snap.matches_name(&normalize_name("a.test").unwrap(), None));
    assert!(!snap.matches_name(&normalize_name("a.test").unwrap(), unknown));
}

#[test]
fn too_many_categories_fails_the_build() {
    let mut cats = Vec::new();
    for index in 0..65 {
        cats.push(format!("cat{index}"));
    }
    let entries = vec![ParsedEntry {
        kind: EntryKind::Name(DomainPattern::Exact(normalize_name("a.test").unwrap())),
        source_text: "a.test".to_string(),
        categories: cats,
        source: None,
        expires_at: None,
    }];
    assert!(matches!(
        Snapshot::build(&entries),
        Err(BuildError::TooManyCategories(65))
    ));
}

#[test]
fn expired_entries_do_not_match() {
    let parsed = parse(
        ListFormat::Json,
        r#"[
            {"domain": "old.test", "expires_at": "2030-01-01T00:00:00Z"},
            {"domain": "new.test"}
        ]"#,
        true,
    )
    .expect("parses");
    // Backdate one entry past expiry without re-parsing.
    let mut entries = parsed.entries;
    entries[0].expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let snap = Snapshot::build(&entries).expect("builds");
    assert!(!snap.matches_name(&normalize_name("old.test").unwrap(), None));
    assert!(snap.matches_name(&normalize_name("new.test").unwrap(), None));
}

#[test]
fn cidr_tables_cover_v4_and_v6() {
    let parsed = parse(ListFormat::Cidr, "10.0.0.0/8\n2001:db8::/32\n", true).expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    assert!(snap.matches_ip("10.9.8.7".parse().unwrap(), None));
    assert!(!snap.matches_ip("11.0.0.1".parse().unwrap(), None));
    assert!(snap.matches_ip("2001:db8::1".parse().unwrap(), None));
    assert!(!snap.matches_ip("2001:db9::1".parse().unwrap(), None));
    assert!(!snap.has_names);
    assert!(snap.has_cidrs);
}

#[test]
fn url_hosts_index_and_raw_follows_action() {
    let parsed = parse(
        ListFormat::Url,
        "https://example.com/a/**\nhttps://other.test/b\n",
        true,
    )
    .expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    let sneaky = RequestUrl::parse("https://example.com/a/../b").expect("request");
    // Normalized path is /b: no match normalized...
    assert!(!snap.matches_url(&sneaky, None, false));
    // ...but the raw path trips deny lists.
    assert!(snap.matches_url(&sneaky, None, true));
    let plain = RequestUrl::parse("https://other.test/b").expect("request");
    assert!(snap.matches_url(&plain, None, false));
    let miss = RequestUrl::parse("https://example.com/b").expect("request");
    assert!(!snap.matches_url(&miss, None, true));
}

fn ctx_with(name: Option<&str>, ip: Option<&str>) -> RequestCtx {
    RequestCtx {
        tier: super::super::super::decide::Tier::T2,
        protocol: None,
        dst_ip: ip.map(|text| text.parse().unwrap()),
        dst_port: None,
        name: name.map(|text| normalize_name(text).unwrap()),
        url: None,
        method: None,
        host_local_allowed: false,
    }
}

#[test]
fn store_closes_three_valued_over_present_and_held_kinds() {
    let parsed = parse(ListFormat::Cidr, "10.0.0.0/8\n", true).expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    let store = SnapshotStore::new();
    store.install("nets", "3", snap);
    let allow: &[String] = &[];
    // Present and matching: yes.
    assert_eq!(
        store.matches(
            "nets@3",
            &ctx_with(None, Some("10.1.2.3")),
            allow,
            Action::Allow
        ),
        Match3::Yes
    );
    // Present and missing: no.
    assert_eq!(
        store.matches(
            "nets@3",
            &ctx_with(None, Some("11.0.0.1")),
            allow,
            Action::Allow
        ),
        Match3::No
    );
    // Name-only context against a CIDR-only list: unknowable yet.
    assert_eq!(
        store.matches(
            "nets@3",
            &ctx_with(Some("example.com"), None),
            allow,
            Action::Allow
        ),
        Match3::Unknown
    );
    // Missing installs and malformed references: closed, never a hit.
    assert_eq!(
        store.matches(
            "nets@9",
            &ctx_with(None, Some("10.1.2.3")),
            allow,
            Action::Allow
        ),
        Match3::No
    );
    assert_eq!(
        store.matches(
            "noversion",
            &ctx_with(None, Some("10.1.2.3")),
            allow,
            Action::Deny
        ),
        Match3::No
    );
}

#[test]
fn store_name_and_url_legs_need_their_knowledge() {
    let parsed = parse(ListFormat::Plain, "example.com\n", true).expect("parses");
    let store = SnapshotStore::new();
    store.install(
        "names",
        "1",
        Snapshot::build(&parsed.entries).expect("builds"),
    );
    let parsed = parse(ListFormat::Url, "https://example.com/a/**\n", true).expect("parses");
    store.install(
        "links",
        "1",
        Snapshot::build(&parsed.entries).expect("builds"),
    );
    let allow: &[String] = &[];
    // IP-only context: names and URL entries cannot match.
    assert_eq!(
        store.matches(
            "names@1",
            &ctx_with(None, Some("10.1.2.3")),
            allow,
            Action::Allow
        ),
        Match3::No
    );
    assert_eq!(
        store.matches(
            "links@1",
            &ctx_with(None, Some("10.1.2.3")),
            allow,
            Action::Allow
        ),
        Match3::No
    );
    // Named context: URL entries stay provisional only when the
    // host could match; mismatches rule out.
    assert_eq!(
        store.matches(
            "links@1",
            &ctx_with(Some("example.com"), None),
            allow,
            Action::Allow
        ),
        Match3::Unknown
    );
    assert_eq!(
        store.matches(
            "links@1",
            &ctx_with(Some("other.test"), None),
            allow,
            Action::Allow
        ),
        Match3::No
    );
}

#[test]
fn deny_lists_see_raw_urls_allow_lists_do_not() {
    let parsed = parse(ListFormat::Url, "https://example.com/a/**\n", true).expect("parses");
    let snap = Snapshot::build(&parsed.entries).expect("builds");
    let store = SnapshotStore::new();
    store.install("links", "1", snap);
    let mut ctx = ctx_with(None, None);
    ctx.url = Some(RequestUrl::parse("https://example.com/a/../b").expect("request"));
    let allow: &[String] = &[];
    assert_eq!(
        store.matches("links@1", &ctx, allow, Action::Deny),
        Match3::Yes
    );
    assert_eq!(
        store.matches("links@1", &ctx, allow, Action::Allow),
        Match3::No
    );
}

#[test]
fn hundred_thousand_names_build_fast_and_query_faster() {
    let mut text = String::new();
    for index in 0..100_000 {
        text.push_str(&format!("host{index}.example.com\n"));
    }
    let started = std::time::Instant::now();
    let parsed = parse(ListFormat::Plain, &text, false).expect("parses");
    assert_eq!(parsed.entries.len(), 100_000);
    let mut entries = parsed.entries;
    entries.push(ParsedEntry {
        kind: EntryKind::Name(DomainPattern::Subdomains(
            normalize_name("wild.test").unwrap(),
        )),
        source_text: "*.wild.test".to_string(),
        categories: Vec::new(),
        source: None,
        expires_at: None,
    });
    let snap = Snapshot::build(&entries).expect("builds");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "100k build too slow: {:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    for index in (0..100_000).step_by(10) {
        let name = normalize_name(&format!("host{index}.example.com")).unwrap();
        assert!(snap.matches_name(&name, None));
    }
    for index in 0..1000 {
        let name = normalize_name(&format!("absent{index}.other.test")).unwrap();
        assert!(!snap.matches_name(&name, None));
    }
    assert!(snap.matches_name(&normalize_name("a.wild.test").unwrap(), None));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "11k queries too slow: {:?}",
        started.elapsed()
    );
}
