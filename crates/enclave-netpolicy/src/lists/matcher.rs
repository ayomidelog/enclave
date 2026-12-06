//! Compiled list matcher.
//!
//! Snapshots answer membership in microseconds from immutable,
//! shareable structures: a bloom pre-filter, an exact fingerprint set,
//! a sorted suffix table for wildcard bases, per-entry category masks,
//! and indexed CIDR/URL tables. The suffix table is the sorted
//! equivalent of a reverse-label trie: queries walk the name's
//! suffixes and binary-search each, which is the same prefix/suffix
//! test without per-node overhead, and the measured memory stays well
//! under the 300 MB target for 5 M names.
//!
//! Matching is three-valued at the store edge: a present field that
//! hits returns `Yes`; a field the snapshot holds but the request
//! omits returns `Unknown` (mirroring rule matchers, so T2 collapse
//! re-evaluates when the address arrives); otherwise `No`. Category
//! selection intersects entry masks; per-entry expiries fail closed
//! past their time.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use super::super::decide::{ListMatcher, Match3, RequestCtx};
use super::super::name::NormalizedName;
use super::super::pattern::DomainPattern;
use super::super::rule::Action;
use super::super::url::{RequestUrl, UrlPattern};
use super::{EntryKind, ParsedEntry};

/// Maximum categories per snapshot: masks are single words.
pub const MAX_CATEGORIES: usize = 64;

/// File-size cap enforced by the snapshot loader (see `snapshot`).
pub const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

/// Target bloom false-positive rate; 16 bits per entry lands ≈0.04%.
const BLOOM_BITS_PER_ENTRY: usize = 16;

/// A matching failure that fails the build (operator-visible at
/// feed-compile time), never a silent widening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    TooManyCategories(usize),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyCategories(count) => write!(
                f,
                "list has {count} categories, at most {MAX_CATEGORIES} fit a mask"
            ),
        }
    }
}

impl std::error::Error for BuildError {}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

fn fnv1a64_seed(bytes: &[u8], seed: u64) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037 ^ seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Bloom {
    bits: Vec<u64>,
    hashes: u32,
}

impl Bloom {
    fn build(items: &[&str]) -> Self {
        let bits = (items.len().saturating_mul(BLOOM_BITS_PER_ENTRY).max(64) + 63) / 64 * 64;
        let hashes = if items.is_empty() {
            1
        } else {
            ((bits as f64 / items.len() as f64) * std::f64::consts::LN_2).round() as u32
        }
        .clamp(1, 30);
        let mut bloom = Self {
            bits: vec![0u64; bits / 64],
            hashes,
        };
        for item in items {
            bloom.insert(item);
        }
        bloom
    }

    fn insert(&mut self, item: &str) {
        let bytes = item.as_bytes();
        let first = fnv1a64(bytes);
        let second = fnv1a64_seed(bytes, 0x9e3779b97f4a7c15);
        let bound = self.bits.len() as u64 * 64;
        for probe in 0..self.hashes as u64 {
            let bit = first.wrapping_add(probe.wrapping_mul(second)) % bound;
            self.bits[bit as usize / 64] |= 1u64 << (bit % 64);
        }
    }

    fn maybe_contains(&self, item: &str) -> bool {
        let bytes = item.as_bytes();
        let first = fnv1a64(bytes);
        let second = fnv1a64_seed(bytes, 0x9e3779b97f4a7c15);
        let bound = self.bits.len() as u64 * 64;
        (0..self.hashes as u64).all(|probe| {
            let bit = first.wrapping_add(probe.wrapping_mul(second)) % bound;
            self.bits[bit as usize / 64] & (1u64 << (bit % 64)) != 0
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuffixKind {
    /// `*.base`: proper suffixes only, never the apex itself.
    Proper,
    /// `**.base`, adblock, RPZ: the apex too.
    Apex,
}

/// One compiled list version: immutable, shareable across threads and
/// workspaces. Built from parsed entries (or rebuilt from a snapshot
/// file, which re-validates every entry on load).
type CidrV4Nets = BTreeMap<u8, Vec<(u32, u64, Option<u64>)>>;
type CidrV6Nets = BTreeMap<u8, Vec<(u128, u64, Option<u64>)>>;

#[derive(Debug, Clone)]
pub struct Snapshot {
    bloom: Bloom,
    exact_fp: Vec<u64>,
    exact_names: Vec<String>,
    exact_mask: Vec<u64>,
    exact_live_until: Vec<Option<u64>>,
    suffix_base: Vec<String>,
    suffix_kind: Vec<SuffixKind>,
    suffix_mask: Vec<u64>,
    cidr_v4: CidrV4Nets,
    cidr_v6: CidrV6Nets,
    url_hosts: BTreeMap<String, Vec<usize>>,
    url_patterns: Vec<(UrlPattern, u64)>,
    url_live_until: Vec<Option<u64>>,
    categories: Vec<String>,
    keyed_expiry: HashMap<String, u64>,
    pub has_names: bool,
    pub has_urls: bool,
    pub has_cidrs: bool,
    pub entry_count: usize,
}

impl Snapshot {
    /// Compile parsed entries. Already-expired entries drop; more than
    /// 64 categories fails the build instead of merging them.
    pub fn build(entries: &[ParsedEntry]) -> Result<Self, BuildError> {
        let mut categories: Vec<String> = entries
            .iter()
            .flat_map(|entry| entry.categories.iter().cloned())
            .collect();
        categories.sort();
        categories.dedup();
        if categories.len() > MAX_CATEGORIES {
            return Err(BuildError::TooManyCategories(categories.len()));
        }
        let now = now_unix();
        let mask_of = |cats: &[String]| -> u64 {
            cats.iter().fold(0u64, |mask, name| {
                categories
                    .iter()
                    .position(|known| known == name)
                    .map_or(mask, |index| mask | (1u64 << index))
            })
        };
        // Missing expiry means immortal; unparseable expiry means
        // already dead. Treating garbage as live would let a typo'd
        // timestamp smuggle a permanent entry past every rotation.
        let live = |entry: &ParsedEntry| match entry.expires_at.as_deref() {
            None => true,
            Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
                .is_ok_and(|when| when.timestamp().max(0) as u64 > now),
        };
        let mut exact: Vec<(u64, String, u64, Option<u64>)> = Vec::new();
        let mut suffix: Vec<(String, SuffixKind, u64)> = Vec::new();
        let mut cidr_v4: CidrV4Nets = BTreeMap::new();
        let mut cidr_v6: CidrV6Nets = BTreeMap::new();
        let mut url_hosts: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut url_patterns: Vec<(UrlPattern, u64)> = Vec::new();
        let mut url_live_until: Vec<Option<u64>> = Vec::new();
        let mut keyed_expiry: HashMap<String, u64> = HashMap::new();
        let mut bloom_items: Vec<&str> = Vec::new();
        let mut entry_count = 0usize;
        for entry in entries {
            if !live(entry) {
                continue;
            }
            entry_count += 1;
            let mask = mask_of(&entry.categories);
            let expiry = entry
                .expires_at
                .as_deref()
                .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                .map(|when| when.timestamp().max(0) as u64);
            match &entry.kind {
                EntryKind::Name(pattern) => match pattern {
                    DomainPattern::Exact(name) => {
                        let fingerprint = fnv1a64(name.as_str().as_bytes());
                        exact.push((fingerprint, name.as_str().to_string(), mask, expiry));
                        bloom_items.push(name.as_str());
                    }
                    DomainPattern::Subdomains(base) => {
                        suffix.push((base.as_str().to_string(), SuffixKind::Proper, mask));
                        bloom_items.push(base.as_str());
                        if let Some(until) = expiry {
                            note_keyed_expiry(&mut keyed_expiry, base.as_str(), until);
                        }
                    }
                    DomainPattern::ApexAndSubdomains(base) => {
                        suffix.push((base.as_str().to_string(), SuffixKind::Apex, mask));
                        bloom_items.push(base.as_str());
                        if let Some(until) = expiry {
                            note_keyed_expiry(&mut keyed_expiry, base.as_str(), until);
                        }
                    }
                },
                EntryKind::Url(pattern) => {
                    let index = url_patterns.len();
                    url_hosts
                        .entry(pattern.host.base().as_str().to_string())
                        .or_default()
                        .push(index);
                    url_patterns.push((pattern.clone(), mask));
                    url_live_until.push(expiry);
                }
                EntryKind::Cidr(rule) => {
                    push_cidr(rule, mask, expiry, &mut cidr_v4, &mut cidr_v6);
                }
            }
        }
        // Sort by fingerprint, then name: colliding names keep
        // separate slots (compared on match), while identical names
        // merge masks and keep the earliest expiry.
        exact.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
        exact.dedup_by(|later, first| {
            if later.0 == first.0 && later.1 == first.1 {
                first.2 |= later.2;
                first.3 = min_expiry(first.3, later.3);
                true
            } else {
                false
            }
        });
        let mut suffix_merged: BTreeMap<String, (SuffixKind, u64)> = BTreeMap::new();
        for (base, kind, mask) in suffix {
            suffix_merged
                .entry(base)
                .and_modify(|(held_kind, held_mask)| {
                    if kind == SuffixKind::Apex {
                        *held_kind = SuffixKind::Apex;
                    }
                    *held_mask |= mask;
                })
                .or_insert((kind, mask));
        }
        let (suffix_base, suffix_rest): (Vec<_>, Vec<_>) = suffix_merged.into_iter().unzip();
        let (suffix_kind, suffix_mask): (Vec<_>, Vec<_>) = suffix_rest.into_iter().unzip();
        for nets in cidr_v4.values_mut() {
            nets.sort_by_key(|(net, _, _)| *net);
            nets.dedup_by(|later, first| {
                if later.0 == first.0 {
                    first.1 |= later.1;
                    first.2 = min_expiry(first.2, later.2);
                    true
                } else {
                    false
                }
            });
        }
        for nets in cidr_v6.values_mut() {
            nets.sort_by_key(|(net, _, _)| *net);
            nets.dedup_by(|later, first| {
                if later.0 == first.0 {
                    first.1 |= later.1;
                    first.2 = min_expiry(first.2, later.2);
                    true
                } else {
                    false
                }
            });
        }
        let has_names = !exact.is_empty() || !suffix_base.is_empty();
        let has_urls = !url_patterns.is_empty();
        let has_cidrs = !cidr_v4.is_empty() || !cidr_v6.is_empty();
        let mut exact_fp = Vec::with_capacity(exact.len());
        let mut exact_names = Vec::with_capacity(exact.len());
        let mut exact_mask = Vec::with_capacity(exact.len());
        let mut exact_live_until = Vec::with_capacity(exact.len());
        for (fingerprint, name, mask, until) in exact {
            exact_fp.push(fingerprint);
            exact_names.push(name);
            exact_mask.push(mask);
            exact_live_until.push(until);
        }
        Ok(Self {
            bloom: Bloom::build(&bloom_items),
            exact_fp,
            exact_names,
            exact_mask,
            exact_live_until,
            suffix_base,
            suffix_kind,
            suffix_mask,
            cidr_v4,
            cidr_v6,
            url_hosts,
            url_patterns,
            url_live_until,
            categories,
            keyed_expiry,
            has_names,
            has_urls,
            has_cidrs,
            entry_count,
        })
    }

    /// Whether `name` (normalized) is listed under `selection` (`None`
    /// selects everything; unknown names select nothing).
    pub fn matches_name(&self, name: &NormalizedName, selection: Option<u64>) -> bool {
        let text = name.as_str();
        let probes = suffix_probes(text);
        if !probes.iter().any(|probe| self.bloom.maybe_contains(probe)) {
            return false;
        }
        // Fingerprints index; names decide. A 64-bit collision must
        // never match a name that is not listed, so walk every slot
        // sharing the fingerprint and compare stored names.
        let fingerprint = fnv1a64(text.as_bytes());
        let mut slot = self.exact_fp.partition_point(|held| *held < fingerprint);
        while slot < self.exact_fp.len() && self.exact_fp[slot] == fingerprint {
            if self.exact_names[slot] == text
                && self.selected(self.exact_mask[slot], selection)
                && self.live_until(self.exact_live_until[slot])
            {
                return true;
            }
            slot += 1;
        }
        for (depth, probe) in probes.iter().enumerate() {
            if self.suffix_index(probe).is_some_and(|index| {
                (self.suffix_kind[index] == SuffixKind::Apex || depth > 0)
                    && self.selected(self.suffix_mask[index], selection)
                    && self.keyed_live(&format!("w:{probe}"))
            }) {
                return true;
            }
        }
        false
    }

    /// Whether `url` is listed under `selection`. `raw_ok` admits the
    /// un-normalized form too (deny lists); allow lists use normalized
    /// only, so encoding tricks cannot admit.
    pub fn matches_url(&self, url: &RequestUrl, selection: Option<u64>, raw_ok: bool) -> bool {
        use super::super::url::HostRef;
        let HostRef::Name(name) = &url.host else {
            return false;
        };
        let mut candidates: Vec<usize> = Vec::new();
        for probe in suffix_probes(name.as_str()) {
            if let Some(indexes) = self.url_hosts.get(&probe) {
                candidates.extend_from_slice(indexes);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        candidates.into_iter().any(|index| {
            let (pattern, mask) = &self.url_patterns[index];
            self.selected(*mask, selection)
                && self.live_until(self.url_live_until[index])
                && (pattern.matches_normalized(url) || (raw_ok && pattern.matches_raw(url)))
        })
    }

    /// Whether any URL entry could match `name` by host. Probe
    /// intersection is necessary but not sufficient for a real match,
    /// which is exactly the Unknown question: provably-irrelevant
    /// names answer No, everything else stays provisional (selection
    /// and expiry only narrow further at the real match).
    fn url_host_maybe_matches(&self, name: &NormalizedName) -> bool {
        suffix_probes(name.as_str())
            .iter()
            .any(|probe| self.url_hosts.contains_key(probe))
    }

    /// Whether `ip` is listed under `selection`. IPv4-mapped IPv6
    /// addresses normalize first, so `::ffff:1.2.3.4` cannot dodge a
    /// listed `1.2.3.4/32`.
    pub fn matches_ip(&self, ip: IpAddr, selection: Option<u64>) -> bool {
        match super::super::cidr::normalize_ip(ip) {
            IpAddr::V4(addr) => {
                let bits = u32::from(addr);
                self.cidr_v4.iter().any(|(len, nets)| {
                    let masked = match len {
                        0 => 0,
                        _ => bits & (!0u32 << (32 - len)),
                    };
                    nets.binary_search_by_key(&masked, |(net, _, _)| *net)
                        .is_ok_and(|at| {
                            self.selected(nets[at].1, selection) && self.live_until(nets[at].2)
                        })
                })
            }
            IpAddr::V6(addr) => {
                let bits = u128::from(addr);
                self.cidr_v6.iter().any(|(len, nets)| {
                    let masked = match len {
                        0 => 0,
                        _ => bits & (!0u128 << (128 - len)),
                    };
                    nets.binary_search_by_key(&masked, |(net, _, _)| *net)
                        .is_ok_and(|at| {
                            self.selected(nets[at].1, selection) && self.live_until(nets[at].2)
                        })
                })
            }
        }
    }

    /// Category names in table order.
    pub fn category_names(&self) -> &[String] {
        &self.categories
    }

    /// Selection mask for `wanted`: unknown names match nothing, so
    /// they contribute no bits (the apply gate rejects them first).
    pub fn selection_mask(&self, wanted: &[String]) -> Option<u64> {
        if wanted.is_empty() {
            return None;
        }
        let mut mask = 0u64;
        for name in wanted {
            if let Some(index) = self.categories.iter().position(|known| known == name) {
                mask |= 1u64 << index;
            }
        }
        Some(mask)
    }

    fn selected(&self, mask: u64, selection: Option<u64>) -> bool {
        selection.is_none_or(|wanted| mask & wanted != 0)
    }

    fn suffix_index(&self, base: &str) -> Option<usize> {
        self.suffix_base
            .binary_search_by(|held| held.as_str().cmp(base))
            .ok()
    }

    fn live_until(&self, until: Option<u64>) -> bool {
        until.is_none_or(|deadline| deadline > now_unix())
    }

    fn keyed_live(&self, key: &str) -> bool {
        self.keyed_expiry
            .get(key)
            .is_none_or(|until| *until > now_unix())
    }
}

/// Earlier of two expiries wins; `None` (immortal) loses to any date.
fn min_expiry(first: Option<u64>, second: Option<u64>) -> Option<u64> {
    match (first, second) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(until), None) | (None, Some(until)) => Some(until),
        (None, None) => None,
    }
}

/// Record a suffix expiry, keeping the earliest when a base repeats.
/// Last-wins would let a re-listed wildcard outlive its first expiry.
fn note_keyed_expiry(keyed: &mut HashMap<String, u64>, base: &str, until: u64) {
    keyed
        .entry(format!("w:{base}"))
        .and_modify(|held| *held = (*held).min(until))
        .or_insert(until);
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        // A clock before the epoch must expire everything, never
        // immortalize it. Matches decide.rs.
        .unwrap_or(u64::MAX)
}

/// The name plus each parent suffix: `a.b.c` probes `a.b.c`, `b.c`,
/// `c`. Depths past the apex are proper-suffix-only matches.
fn suffix_probes(name: &str) -> Vec<String> {
    let mut probes = vec![name.to_string()];
    let mut rest = name;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        probes.push(rest.to_string());
    }
    probes
}

fn push_cidr(
    rule: &super::super::cidr::CidrRule,
    mask: u64,
    expiry: Option<u64>,
    cidr_v4: &mut CidrV4Nets,
    cidr_v6: &mut CidrV6Nets,
) {
    let (net, len) = rule.network();
    match net {
        IpAddr::V4(addr) => {
            cidr_v4
                .entry(len)
                .or_default()
                .push((u32::from(addr), mask, expiry));
        }
        IpAddr::V6(addr) => {
            cidr_v6
                .entry(len)
                .or_default()
                .push((u128::from(addr), mask, expiry));
        }
    }
}

/// Reference parse: `name@version`. Channels resolve daemon-side at
/// apply; netd only ever sees exact versions.
fn split_reference(reference: &str) -> Option<(String, String)> {
    let (name, version) = reference.split_once('@')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// Installed snapshots by (list, version), shared across query
/// threads. Installs swap whole snapshots; queries never observe a
/// half-installed list.
#[derive(Debug, Default)]
pub struct SnapshotStore {
    inner: std::sync::RwLock<HashMap<(String, String), std::sync::Arc<Snapshot>>>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(&self, name: &str, version: &str, snapshot: Snapshot) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(
                (name.to_string(), version.to_string()),
                std::sync::Arc::new(snapshot),
            );
        }
    }

    pub fn installed(&self, name: &str, version: &str) -> bool {
        self.inner
            .read()
            .map(|guard| guard.contains_key(&(name.to_string(), version.to_string())))
            .unwrap_or(false)
    }

    pub fn remove(&self, name: &str, version: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(&(name.to_string(), version.to_string()));
        }
    }

    fn lookup(&self, name: &str, version: &str) -> Option<std::sync::Arc<Snapshot>> {
        self.inner
            .read()
            .ok()?
            .get(&(name.to_string(), version.to_string()))
            .cloned()
    }
}

impl ListMatcher for SnapshotStore {
    fn matches(
        &self,
        reference: &str,
        ctx: &RequestCtx,
        categories: &[String],
        action: Action,
    ) -> Match3 {
        let Some((name, version)) = split_reference(reference) else {
            return Match3::No;
        };
        let Some(snapshot) = self.lookup(&name, &version) else {
            // Missing installs fail closed at apply (the daemon refuses
            // unresolvable references); a query racing an install sees
            // nothing rather than blocking.
            return Match3::No;
        };
        let selection = snapshot.selection_mask(categories);
        // Name and URL entries need their knowledge, mirroring rule
        // matchers: a name that matches nothing answers No (never a
        // provisional grant through an unrelated list), and a URL
        // entry without a request URL stays Unknown only when its
        // host could match the known name. CIDR entries keep the
        // provisional Unknown on a missing IP for the answer
        // collapse.
        if let Some(name) = ctx.name.as_ref() {
            if snapshot.matches_name(name, selection) {
                return Match3::Yes;
            }
        }
        if let Some(url) = ctx.url.as_ref() {
            let raw_ok = action == Action::Deny;
            if snapshot.matches_url(url, selection, raw_ok) {
                return Match3::Yes;
            }
        } else if let Some(name) = ctx.name.as_ref() {
            if snapshot.url_host_maybe_matches(name) {
                return Match3::Unknown;
            }
        }
        if let Some(ip) = ctx.dst_ip {
            if snapshot.matches_ip(ip, selection) {
                return Match3::Yes;
            }
            return Match3::No;
        }
        if snapshot.has_cidrs {
            return Match3::Unknown;
        }
        Match3::No
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::name::normalize_name;
    use super::super::super::url::RequestUrl;
    use super::super::parse::{parse, ListFormat};
    use super::*;

    fn snapshot(text: &str) -> Snapshot {
        let parsed = parse(ListFormat::Plain, text, true).expect("parses");
        Snapshot::build(&parsed.entries).expect("builds")
    }

    fn annotated(
        kind: EntryKind,
        categories: Vec<String>,
        expires_at: Option<&str>,
    ) -> ParsedEntry {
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
        let parsed =
            parse(ListFormat::Wildcard, "*.sub.test\n**.apex.test\n", true).expect("parses");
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
}
