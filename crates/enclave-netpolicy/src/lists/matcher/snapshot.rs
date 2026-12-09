use super::*;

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
pub(crate) type CidrV4Nets = BTreeMap<u8, Vec<(u32, u64, Option<u64>)>>;
pub(crate) type CidrV6Nets = BTreeMap<u8, Vec<(u128, u64, Option<u64>)>>;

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
    pub(crate) keyed_expiry: HashMap<String, u64>,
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
        use crate::url::HostRef;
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
    pub(crate) fn url_host_maybe_matches(&self, name: &NormalizedName) -> bool {
        suffix_probes(name.as_str())
            .iter()
            .any(|probe| self.url_hosts.contains_key(probe))
    }

    /// Whether `ip` is listed under `selection`. IPv4-mapped IPv6
    /// addresses normalize first, so `::ffff:1.2.3.4` cannot dodge a
    /// listed `1.2.3.4/32`.
    pub fn matches_ip(&self, ip: IpAddr, selection: Option<u64>) -> bool {
        match crate::cidr::normalize_ip(ip) {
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
