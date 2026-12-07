use super::*;

/// One observed name: verdicts, T3 destination ports, sightings.
#[derive(Debug, Clone, Default)]
pub struct ObservedName {
    pub hits: u64,
    pub allowed: u64,
    pub denied: u64,
    pub would_deny: u64,
    pub ports: BTreeSet<u16>,
    pub first_seen: String,
    pub last_seen: String,
    pub sample_ips: Vec<String>,
    /// Registrable domain (`example.com` for `a.b.example.com`),
    /// empty when the name does not normalize.
    pub registrable: String,
    /// Transports seen (`tcp`, `udp`), tiers seen (`T2`, `T3`).
    pub protocols: BTreeSet<String>,
    pub tiers: BTreeSet<String>,
    /// URL path-prefix patterns from intercepted requests
    /// (`https://host/first-segment/**`), for url-prefix granularity.
    pub url_prefixes: BTreeSet<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

impl ObservedName {
    fn observe(&mut self, record: &DecisionRecord) {
        self.hits += 1;
        match record.verdict {
            RecordVerdict::Allow => self.allowed += 1,
            RecordVerdict::Deny => self.denied += 1,
            RecordVerdict::WouldDeny => self.would_deny += 1,
        }
        // Only T3 ports name real destinations; T2 ports are the
        // upstream resolver's 53.
        if record.tier == Tier::T3 {
            if let Some(port) = record.dst_port {
                if self.ports.len() < PORT_CAP {
                    self.ports.insert(port);
                }
            }
        }
        if self.first_seen.is_empty() || record.ts < self.first_seen {
            self.first_seen = record.ts.clone();
        }
        if record.ts > self.last_seen {
            self.last_seen = record.ts.clone();
        }
        for answer in &record.answers {
            if self.sample_ips.len() >= SAMPLE_IPS {
                break;
            }
            if !self.sample_ips.contains(answer) {
                self.sample_ips.push(answer.clone());
            }
        }
        if let Some(protocol) = record.protocol {
            self.protocols
                .insert(format!("{protocol:?}").to_ascii_lowercase());
        }
        self.tiers.insert(format!("{:?}", record.tier));
        if self.registrable.is_empty() {
            if let Some(name) = record.name.as_deref() {
                if let Ok(normalized) = enclave_netpolicy::name::normalize_name(name) {
                    if let Some(registrable) =
                        enclave_netpolicy::psl::registrable_domain(&normalized)
                    {
                        self.registrable = registrable.to_string();
                    }
                }
            }
        }
        if let Some(url) = record.url.as_deref() {
            if self.url_prefixes.len() < PREFIX_CAP {
                if let Some(prefix) = url_prefix_pattern(url) {
                    self.url_prefixes.insert(prefix);
                }
            }
        }
        self.bytes_out += record.bytes_out.unwrap_or(0);
        self.bytes_in += record.bytes_in.unwrap_or(0);
    }
}

/// Reduce an intercepted request URL to a path-prefix pattern:
/// scheme, host, and first path segment, with `/**` below it. `None`
/// when the URL does not parse (nothing to derive a rule from).
fn url_prefix_pattern(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let mut pattern = format!("{}://{host}", parsed.scheme());
    match parsed
        .path_segments()
        .and_then(|mut segments| segments.next())
    {
        Some(first) if !first.is_empty() => {
            pattern.push('/');
            pattern.push_str(first);
            pattern.push_str("/**");
        }
        _ => pattern.push_str("/**"),
    }
    Some(pattern)
}

/// Aggregate decision records into per-name observations, newest
/// names first by hit count. Records without a name (bare IP flows)
/// do not aggregate: learn suggests name rules, not address rules.
pub fn aggregate(records: &[DecisionRecord]) -> BTreeMap<String, ObservedName> {
    let mut names: BTreeMap<String, ObservedName> = BTreeMap::new();
    for record in records {
        let Some(name) = record.name.as_deref() else {
            continue;
        };
        if !names.contains_key(name) && names.len() >= AGGREGATE_NAME_CAP {
            continue;
        }
        names.entry(name.to_string()).or_default().observe(record);
    }
    names
}

/// Render one observation for show/generate responses.
pub fn render_observed(name: &str, observed: &ObservedName) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "registrable_domain": observed.registrable,
        "hits": observed.hits,
        "allowed": observed.allowed,
        "denied": observed.denied,
        "would_deny": observed.would_deny,
        "ports": observed.ports.iter().collect::<Vec<_>>(),
        "protocols": observed.protocols.iter().collect::<Vec<_>>(),
        "tiers_seen": observed.tiers.iter().collect::<Vec<_>>(),
        "first_seen": observed.first_seen,
        "last_seen": observed.last_seen,
        "sample_ips": observed.sample_ips,
        "url_prefixes": observed.url_prefixes.iter().collect::<Vec<_>>(),
        "bytes_out": observed.bytes_out,
        "bytes_in": observed.bytes_in,
    })
}

/// Sort aggregate entries by hits descending, names ascending.
pub fn by_hits(aggregate: &BTreeMap<String, ObservedName>) -> Vec<(&String, &ObservedName)> {
    let mut entries: Vec<_> = aggregate.iter().collect();
    entries.sort_by(|left, right| {
        right
            .1
            .hits
            .cmp(&left.1.hits)
            .then_with(|| left.0.cmp(right.0))
    });
    entries
}

/// A rule id from a name: lowercase alphanumerics and dashes.
/// Collisions across names are the operator's review step, not a
/// silent rename: generation never invents suffixes.
pub fn slug_id(name: &str) -> String {
    let mut slug = String::from("learn-");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            slug.push(byte.to_ascii_lowercase() as char);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    while slug.len() > 6 && slug.ends_with('-') {
        slug.pop();
    }
    slug.truncate(64);
    slug
}
