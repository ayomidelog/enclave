//! List file formats (PRD 13.2).
//!
//! Strict line parsers for every feed format Enclave ingests, reporting
//! per-file statistics: accepted, duplicates, rejected (with reasons),
//! skipped, and (adblock only) unsupported lines. Rejected entries never
//! abort a load unless `strict` is set; unparseable JSON always fails,
//! so a truncated feed keeps the last good snapshot instead of widening.
//!
//! Matching semantics follow PRD 13.8: plain and hosts entries are
//! exact; wildcard entries use the policy grammar; domain-anchored
//! adblock entries and RPZ entries cover subdomains; everything
//! normalizes through the same name parser as policy patterns.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::super::cidr::CidrRule;
use super::super::name::normalize_name;
use super::super::pattern::DomainPattern;
use super::super::url::UrlPattern;

/// A feed file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListFormat {
    Plain,
    Hosts,
    Wildcard,
    Adblock,
    Rpz,
    Url,
    Cidr,
    Json,
}

impl std::str::FromStr for ListFormat {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input.to_ascii_lowercase().as_str() {
            "plain" => Ok(Self::Plain),
            "hosts" => Ok(Self::Hosts),
            "wildcard" => Ok(Self::Wildcard),
            "adblock" => Ok(Self::Adblock),
            "rpz" => Ok(Self::Rpz),
            "url" => Ok(Self::Url),
            "cidr" => Ok(Self::Cidr),
            "json" => Ok(Self::Json),
            other => Err(format!("unknown list format '{other}'")),
        }
    }
}

/// One parsed list entry: what it matches plus its annotations.
/// Categories union across duplicate lines; `expires_at` is validated
/// RFC3339 (expired entries skip instead of loading). `source_text`
/// re-parses to the same entry, so snapshots round-trip through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEntry {
    pub kind: EntryKind,
    pub source_text: String,
    pub categories: Vec<String>,
    pub source: Option<String>,
    pub expires_at: Option<String>,
}

/// What an entry matches. Names share the policy pattern grammar, so
/// exact and wildcard forms behave identically to policy rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Name(DomainPattern),
    Url(UrlPattern),
    Cidr(CidrRule),
}

/// Per-file load statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseStats {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub rejected_by_reason: BTreeMap<String, usize>,
    pub first_rejected: Vec<(usize, String)>,
    pub skipped: usize,
    pub unsupported_lines: usize,
}

/// A parsed list file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedList {
    pub entries: Vec<ParsedEntry>,
    pub stats: ParseStats,
}

/// A load that cannot proceed: strict mode hit a rejection, or the
/// JSON itself is unparseable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    StrictRejected { line: usize, reason: String },
    JsonSyntax(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StrictRejected { line, reason } => {
                write!(f, "line {line} rejected in strict mode: {reason}")
            }
            Self::JsonSyntax(error) => write!(f, "unparseable JSON list: {error}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Cap for retained rejection examples; counts are unbounded.
const MAX_REJECTED_EXAMPLES: usize = 16;

/// Parse `text` as `format`. See the module docs for strictness.
pub fn parse(format: ListFormat, text: &str, strict: bool) -> Result<ParsedList, ParseError> {
    let mut loader = Loader::new(strict);
    match format {
        ListFormat::Json => parse_json(text, &mut loader)?,
        _ => {
            for (index, line) in text.lines().enumerate() {
                let line_no = index + 1;
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    // Adblock `#` lines are cosmetic rules, not comments.
                    if format == ListFormat::Adblock && line.starts_with('#') {
                        loader.unsupported();
                        continue;
                    }
                    loader.skipped();
                    continue;
                }
                match format {
                    ListFormat::Plain => parse_plain(line, line_no, &mut loader)?,
                    ListFormat::Hosts => parse_hosts(line, line_no, &mut loader)?,
                    ListFormat::Wildcard => parse_wildcard(line, line_no, &mut loader)?,
                    ListFormat::Adblock => parse_adblock(line, line_no, &mut loader)?,
                    ListFormat::Rpz => parse_rpz(line, line_no, &mut loader)?,
                    ListFormat::Url => parse_url(line, line_no, &mut loader)?,
                    ListFormat::Cidr => parse_cidr(line, line_no, &mut loader)?,
                    ListFormat::Json => unreachable!("handled above"),
                }
            }
        }
    }
    Ok(loader.finish())
}

struct Loader {
    strict: bool,
    entries: Vec<ParsedEntry>,
    seen: HashSet<String>,
    stats: ParseStats,
}

impl Loader {
    fn new(strict: bool) -> Self {
        Self {
            strict,
            entries: Vec::new(),
            seen: HashSet::new(),
            stats: ParseStats::default(),
        }
    }

    fn finish(self) -> ParsedList {
        ParsedList {
            entries: self.entries,
            stats: self.stats,
        }
    }

    fn skipped(&mut self) {
        self.stats.skipped += 1;
    }

    fn unsupported(&mut self) {
        self.stats.unsupported_lines += 1;
    }

    fn reject(&mut self, line: usize, reason: String) -> Result<(), ParseError> {
        self.stats.rejected += 1;
        *self
            .stats
            .rejected_by_reason
            .entry(reason.clone())
            .or_insert(0) += 1;
        if self.stats.first_rejected.len() < MAX_REJECTED_EXAMPLES {
            self.stats.first_rejected.push((line, reason.clone()));
        }
        if self.strict {
            return Err(ParseError::StrictRejected { line, reason });
        }
        Ok(())
    }

    fn accept(&mut self, kind: EntryKind, source_text: &str) {
        self.accept_annotated(kind, source_text, Vec::new(), None, None);
    }

    fn accept_annotated(
        &mut self,
        kind: EntryKind,
        source_text: &str,
        categories: Vec<String>,
        source: Option<String>,
        expires_at: Option<String>,
    ) {
        let key = entry_key(&kind);
        if !self.seen.insert(key) {
            self.stats.duplicates += 1;
            if let Some(prior) = self.entries.iter_mut().find(|entry| entry.kind == kind) {
                for category in categories {
                    if !prior.categories.contains(&category) {
                        prior.categories.push(category);
                    }
                }
                prior.categories.sort();
                if prior.source.is_none() {
                    prior.source = source;
                }
                // Duplicate expiries narrow to the earliest: re-listing
                // an entry must not extend a rotation it already set.
                prior.expires_at = earlier_expiry(prior.expires_at.take(), expires_at);
            }
            return;
        }
        let mut categories = categories;
        categories.sort();
        categories.dedup();
        self.stats.accepted += 1;
        self.entries.push(ParsedEntry {
            kind,
            source_text: source_text.to_string(),
            categories,
            source,
            expires_at,
        });
    }
}

/// Earlier of two expiries wins; an unparseable timestamp counts as
/// already expired (fail closed), and a missing one as immortal.
fn earlier_expiry(first: Option<String>, second: Option<String>) -> Option<String> {
    fn rank(raw: &Option<String>) -> Option<i64> {
        raw.as_ref().map(|text| {
            chrono::DateTime::parse_from_rfc3339(text)
                .map(|when| when.timestamp())
                .unwrap_or(i64::MIN)
        })
    }
    match (rank(&first), rank(&second)) {
        (Some(left), Some(right)) if left <= right => first,
        (Some(_), Some(_)) => second,
        (Some(_), None) => first,
        (None, Some(_)) => second,
        (None, None) => None,
    }
}

fn entry_key(kind: &EntryKind) -> String {
    match kind {
        EntryKind::Name(pattern) => format!("name:{pattern:?}"),
        EntryKind::Url(pattern) => format!("url:{pattern:?}"),
        EntryKind::Cidr(rule) => format!("cidr:{rule:?}"),
    }
}

/// Plain domain list: one exact name per line.
fn parse_plain(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    match normalize_name(line) {
        Ok(name) => {
            loader.accept(EntryKind::Name(DomainPattern::Exact(name)), line);
            Ok(())
        }
        Err(error) => loader.reject(line_no, format!("invalid domain: {error}")),
    }
}

/// Hosts file: an IP literal followed by one or more exact names.
/// Inline `#` comments terminate the line; only the names load.
fn parse_hosts(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    let body = line.split('#').next().unwrap_or("").trim();
    if body.is_empty() {
        loader.skipped();
        return Ok(());
    }
    let mut tokens = body.split_whitespace();
    let Some(addr) = tokens.next() else {
        loader.skipped();
        return Ok(());
    };
    if addr.parse::<std::net::IpAddr>().is_err() {
        return loader.reject(
            line_no,
            format!("hosts line needs a leading IP, got '{addr}'"),
        );
    }
    let mut any = false;
    for name in tokens {
        any = true;
        match normalize_name(name) {
            Ok(normalized) => {
                loader.accept(EntryKind::Name(DomainPattern::Exact(normalized)), name);
            }
            Err(error) => loader.reject(line_no, format!("invalid domain '{name}': {error}"))?,
        }
    }
    if !any {
        loader.reject(line_no, "hosts line names no domains".to_string())?;
    }
    Ok(())
}

/// Wildcard list: policy-grammar patterns, exact or starred.
fn parse_wildcard(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    match DomainPattern::parse(line) {
        Ok(pattern) => {
            loader.accept(EntryKind::Name(pattern), line);
            Ok(())
        }
        Err(error) => loader.reject(line_no, error.to_string()),
    }
}

/// Adblock-style domain subset: bare `||domain^` rules (plus trailing
/// `|` anchors), which include subdomains. Everything else — options,
/// paths, exceptions, regexps, cosmetic rules — counts unsupported:
/// silently widening a path- or option-scoped rule to a whole domain
/// would over-allow when the list is used to allow.
fn parse_adblock(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    if line.starts_with('!') || line.starts_with('[') {
        loader.skipped();
        return Ok(());
    }
    let Some(rest) = line.strip_prefix("||") else {
        loader.unsupported();
        return Ok(());
    };
    let Some(caret) = rest.find('^') else {
        loader.unsupported();
        return Ok(());
    };
    let (domain, tail) = rest.split_at(caret);
    let tail = &tail[1..];
    if !tail.chars().all(|byte| byte == '|') {
        loader.unsupported();
        return Ok(());
    }
    if domain.is_empty() {
        return loader.reject(line_no, "empty adblock domain".to_string());
    }
    match normalize_name(domain) {
        Ok(name) => {
            loader.accept(
                EntryKind::Name(DomainPattern::ApexAndSubdomains(name)),
                line,
            );
            Ok(())
        }
        Err(error) => loader.reject(line_no, format!("invalid adblock domain: {error}")),
    }
}

/// RPZ-like zone: `name [ttl] [class] CNAME .` entries, covering the
/// name and its subdomains per RPZ semantics. Anything else rejects:
/// only the null-CNAME action is in the subset.
fn parse_rpz(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    let body = line.split('#').next().unwrap_or("").trim();
    if body.is_empty() {
        loader.skipped();
        return Ok(());
    }
    let tokens: Vec<&str> = body.split_whitespace().collect();
    if tokens.len() < 3 || tokens.len() > 5 {
        return loader.reject(
            line_no,
            "RPZ line wants 'name [ttl] [class] CNAME .'".to_string(),
        );
    }
    if !tokens[tokens.len() - 2].eq_ignore_ascii_case("cname") || tokens[tokens.len() - 1] != "." {
        return loader.reject(line_no, "RPZ subset covers 'CNAME .' only".to_string());
    }
    let mut middle = &tokens[1..tokens.len() - 2];
    if let Some((ttl, rest)) = middle.split_first() {
        if ttl.chars().all(|byte| byte.is_ascii_digit()) {
            middle = rest;
        }
    }
    if let Some((class, rest)) = middle.split_first() {
        if class.eq_ignore_ascii_case("in") || class.eq_ignore_ascii_case("ch") {
            middle = rest;
        }
    }
    if !middle.is_empty() {
        return loader.reject(
            line_no,
            "RPZ line wants 'name [ttl] [class] CNAME .'".to_string(),
        );
    }
    let base = tokens[0].strip_suffix('.').unwrap_or(tokens[0]);
    match normalize_name(base) {
        Ok(name) => {
            loader.accept(
                EntryKind::Name(DomainPattern::ApexAndSubdomains(name)),
                body,
            );
            Ok(())
        }
        Err(error) => loader.reject(line_no, format!("invalid RPZ name: {error}")),
    }
}

/// URL list: one URL pattern per line (policy URL grammar).
fn parse_url(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    match UrlPattern::parse(line) {
        Ok(pattern) => {
            loader.accept(EntryKind::Url(pattern), line);
            Ok(())
        }
        Err(error) => loader.reject(line_no, error.to_string()),
    }
}

/// CIDR list: one CIDR per line.
fn parse_cidr(line: &str, line_no: usize, loader: &mut Loader) -> Result<(), ParseError> {
    match CidrRule::parse(line) {
        Ok(rule) => {
            loader.accept(EntryKind::Cidr(rule), line);
            Ok(())
        }
        Err(error) => loader.reject(line_no, error.to_string()),
    }
}

/// JSON list: an array of entries, or an object with an `entries`
/// array. Each entry needs `domain` (exact or wildcard pattern) and
/// may carry `category`, `source`, and `expires_at` (RFC3339; expired
/// entries skip). Unknown fields are ignored for forward compatibility.
/// Unparseable JSON fails the whole load: a truncated feed must keep
/// the last good snapshot, never widen.
fn parse_json(text: &str, loader: &mut Loader) -> Result<(), ParseError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| ParseError::JsonSyntax(error.to_string()))?;
    let entries = match &value {
        serde_json::Value::Array(entries) => entries.clone(),
        serde_json::Value::Object(map) => match map.get("entries") {
            Some(serde_json::Value::Array(entries)) => entries.clone(),
            _ => {
                return Err(ParseError::JsonSyntax(
                    "expected an array or an object with 'entries'".to_string(),
                ))
            }
        },
        _ => {
            return Err(ParseError::JsonSyntax(
                "expected an array or an object with 'entries'".to_string(),
            ))
        }
    };
    for (index, entry) in entries.iter().enumerate() {
        let line_no = index + 1;
        let Some(object) = entry.as_object() else {
            loader.reject(line_no, "entry is not an object".to_string())?;
            continue;
        };
        let Some(domain) = object.get("domain").and_then(serde_json::Value::as_str) else {
            loader.reject(line_no, "entry is missing its domain".to_string())?;
            continue;
        };
        let pattern = match DomainPattern::parse(domain) {
            Ok(pattern) => pattern,
            Err(error) => {
                loader.reject(line_no, error.to_string())?;
                continue;
            }
        };
        let category = object
            .get("category")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let source = object
            .get("source")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let mut expires_at = None;
        if let Some(raw) = object.get("expires_at").and_then(serde_json::Value::as_str) {
            match chrono::DateTime::parse_from_rfc3339(raw) {
                Ok(when) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|elapsed| elapsed.as_secs())
                        // A clock before the epoch expires everything,
                        // matching the matcher and decide clocks.
                        .unwrap_or(u64::MAX);
                    if when.timestamp().max(0) as u64 <= now {
                        loader.skipped();
                        continue;
                    }
                    expires_at = Some(raw.to_string());
                }
                Err(_) => {
                    loader.reject(line_no, format!("bad expires_at '{raw}'"))?;
                    continue;
                }
            }
        }
        loader.accept_annotated(
            EntryKind::Name(pattern),
            domain,
            category.into_iter().collect(),
            source,
            expires_at,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &ParsedList) -> Vec<String> {
        list.entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                EntryKind::Name(pattern) => Some(format!("{pattern:?}")),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn plain_takes_exact_names_comments_and_blanks() {
        let list = parse(
            ListFormat::Plain,
            "# a comment\n\nexample.com\nEXAMPLE.com\nbad name\n",
            false,
        )
        .expect("parses");
        assert_eq!(
            names(&list),
            vec!["Exact(NormalizedName(\"example.com\"))".to_string()]
        );
        assert_eq!(list.stats.accepted, 1);
        assert_eq!(list.stats.duplicates, 1);
        assert_eq!(list.stats.rejected, 1);
        assert_eq!(list.stats.skipped, 2);
    }

    #[test]
    fn hosts_uses_only_valid_names_after_an_ip() {
        let list = parse(
            ListFormat::Hosts,
            "0.0.0.0 tracker.test ads.test # inline\n127.0.0.1 localhost\nnotaip bad.test\n",
            false,
        )
        .expect("parses");
        assert_eq!(list.entries.len(), 3);
        assert_eq!(list.stats.accepted, 3);
        assert_eq!(list.stats.rejected, 1);
    }

    #[test]
    fn wildcard_follows_the_policy_grammar() {
        let list = parse(
            ListFormat::Wildcard,
            "example.com\n*.example.com\n**.example.com\nsub*.example.com\n",
            false,
        )
        .expect("parses");
        assert_eq!(list.entries.len(), 3);
        assert_eq!(list.stats.rejected, 1);
        assert!(matches!(
            list.entries[1].kind,
            EntryKind::Name(DomainPattern::Subdomains(_))
        ));
    }

    #[test]
    fn adblock_keeps_bare_anchored_rules_and_counts_the_rest() {
        let list = parse(
            ListFormat::Adblock,
            concat!(
                "! comment\n",
                "||example.com^\n",
                "||other.test^|\n",
                "||path.test^/ads\n",
                "||options.test^$third-party\n",
                "@@||except.test^\n",
                "|http://url.test/\n",
                "##.cosmetic\n",
            ),
            false,
        )
        .expect("parses");
        assert_eq!(list.entries.len(), 2);
        assert!(matches!(
            list.entries[0].kind,
            EntryKind::Name(DomainPattern::ApexAndSubdomains(_))
        ));
        assert_eq!(list.stats.skipped, 1);
        assert_eq!(list.stats.unsupported_lines, 5);
    }

    #[test]
    fn rpz_covers_null_cname_forms() {
        let list = parse(
            ListFormat::Rpz,
            "evil.test CNAME .\nslow.test 300 IN CNAME .\nwall.test A 192.0.2.1\n",
            false,
        )
        .expect("parses");
        assert_eq!(list.entries.len(), 2);
        assert!(matches!(
            list.entries[0].kind,
            EntryKind::Name(DomainPattern::ApexAndSubdomains(_))
        ));
        assert_eq!(list.stats.rejected, 1);
    }

    #[test]
    fn url_and_cidr_defer_to_policy_grammars() {
        let urls =
            parse(ListFormat::Url, "https://example.com/a/**\n:::bad\n", false).expect("parses");
        assert_eq!(urls.entries.len(), 1);
        assert_eq!(urls.stats.rejected, 1);
        let cidrs = parse(ListFormat::Cidr, "10.0.0.0/8\n999.0.0.0/8\n", false).expect("parses");
        assert_eq!(cidrs.entries.len(), 1);
        assert_eq!(cidrs.stats.rejected, 1);
    }

    #[test]
    fn json_reads_annotations_skips_expired_and_fails_truncated() {
        let list = parse(
            ListFormat::Json,
            r#"[
                {"domain": "a.test", "category": "ads", "source": "feed"},
                {"domain": "*.b.test", "category": "trackers"},
                {"domain": "a.test", "category": "malware"},
                {"domain": "old.test", "expires_at": "2001-01-01T00:00:00Z"},
                {"domain": "c.test", "expires_at": "not-a-time"},
                {"nope": true}
            ]"#,
            false,
        )
        .expect("parses");
        assert_eq!(list.entries.len(), 2);
        assert_eq!(list.entries[0].categories, vec!["ads", "malware"]);
        assert_eq!(list.entries[0].source.as_deref(), Some("feed"));
        assert_eq!(list.stats.duplicates, 1);
        assert_eq!(list.stats.skipped, 1);
        assert_eq!(list.stats.rejected, 2);
        assert!(parse(ListFormat::Json, "[{\"domain\":", false).is_err());
    }

    #[test]
    fn strict_aborts_on_first_rejection() {
        let error = parse(ListFormat::Plain, "good.test\nbad name\n", true).unwrap_err();
        assert!(matches!(error, ParseError::StrictRejected { line: 2, .. }));
    }
}
