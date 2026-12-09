//! Snapshot file format (v1): frozen list entries plus annotations.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! magic[4] "ENLS", version[u32]=1
//! cat_count[u64], cats[{len[u32], bytes}...]
//! source_count[u64], sources[{len[u32], bytes}...]
//! entry_count[u64], entries[{kind[u8], vlen[u32], value[bytes],
//!                            ncat[u32], cat_idx[u32]...,
//!                            source_idx[u32] (u32::MAX = none)}...]
//! expiry_count[u64], expiries[{entry_idx[u64], unix[u64]}...]
//! sha256[32] over all preceding bytes
//! ```
//!
//! Entry kinds: 0 = exact name, 1 = subdomains base, 2 = apex base
//! (values are normalized bases), 3 = URL line, 4 = CIDR line (values
//! re-parse on load). Loading bounds-checks every offset, verifies
//! the digest, re-validates every value, and rebuilds all indexes, so
//! a corrupt or tampered file fails closed instead of matching wrong.
//! Unknown versions reject; there is no skip-unknown-sections mode, by
//! design (skipping a denied section would silently widen).

use super::super::cidr::CidrRule;
use super::super::name::normalize_name;
use super::super::pattern::DomainPattern;
use super::super::url::UrlPattern;
use super::matcher::MAX_CATEGORIES;
use super::{EntryKind, ParsedEntry};

pub const SNAPSHOT_MAGIC: [u8; 4] = *b"ENLS";
pub const SNAPSHOT_VERSION: u32 = 1;
const SHA256_LEN: usize = 32;
const MAX_VALUE_BYTES: usize = 4096;
const NONE_SOURCE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    TooLarge(u64),
    Truncated,
    BadMagic,
    BadVersion(u32),
    BadDigest,
    BadKind(u8),
    BadValue(String),
    BadCategory(u32),
    BadSource(u32),
    BadExpiry(u64),
    TooManyCategories(usize),
    ValueTooLong(usize),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(size) => write!(f, "snapshot is {size} bytes, capped"),
            Self::Truncated => write!(f, "snapshot ends mid-field"),
            Self::BadMagic => write!(f, "snapshot magic mismatch"),
            Self::BadVersion(version) => write!(f, "snapshot version {version} unsupported"),
            Self::BadDigest => write!(f, "snapshot digest mismatch"),
            Self::BadKind(kind) => write!(f, "snapshot entry kind {kind} unknown"),
            Self::BadValue(value) => write!(f, "snapshot value fails re-validation: {value}"),
            Self::BadCategory(index) => write!(f, "snapshot category index {index} out of range"),
            Self::BadSource(index) => write!(f, "snapshot source index {index} out of range"),
            Self::BadExpiry(index) => write!(f, "snapshot expiry entry {index} out of range"),
            Self::TooManyCategories(count) => {
                write!(
                    f,
                    "snapshot has {count} categories, at most {MAX_CATEGORIES}"
                )
            }
            Self::ValueTooLong(len) => write!(f, "snapshot value is {len} bytes, capped"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Serialize parsed entries to snapshot bytes. Fails only on
/// structural violations (too many categories, over-long values);
/// entry contents were validated at parse time.
pub fn save(entries: &[ParsedEntry]) -> Result<Vec<u8>, SnapshotError> {
    let mut categories: Vec<String> = entries
        .iter()
        .flat_map(|entry| entry.categories.iter().cloned())
        .collect();
    categories.sort();
    categories.dedup();
    if categories.len() > MAX_CATEGORIES {
        return Err(SnapshotError::TooManyCategories(categories.len()));
    }
    let mut sources: Vec<String> = entries
        .iter()
        .filter_map(|entry| entry.source.clone())
        .collect();
    sources.sort();
    sources.dedup();
    let mut out = Vec::new();
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    push_table(&mut out, &categories);
    push_table(&mut out, &sources);
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    let mut expiries: Vec<(u64, u64)> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let (kind, value) = encode_entry(entry)?;
        out.push(kind);
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        let mut indexes: Vec<u32> = entry
            .categories
            .iter()
            .filter_map(|name| categories.iter().position(|known| known == name))
            .map(|position| position as u32)
            .collect();
        indexes.sort_unstable();
        indexes.dedup();
        out.extend_from_slice(&(indexes.len() as u32).to_le_bytes());
        for position in indexes {
            out.extend_from_slice(&position.to_le_bytes());
        }
        let source = entry
            .source
            .as_deref()
            .and_then(|name| sources.iter().position(|known| known == name))
            .map_or(NONE_SOURCE, |position| position as u32);
        out.extend_from_slice(&source.to_le_bytes());
        if let Some(raw) = entry.expires_at.as_deref() {
            if let Ok(when) = chrono::DateTime::parse_from_rfc3339(raw) {
                expiries.push((index as u64, when.timestamp().max(0) as u64));
            }
        }
    }
    out.extend_from_slice(&(expiries.len() as u64).to_le_bytes());
    for (index, until) in expiries {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&until.to_le_bytes());
    }
    let digest = sha256(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn push_table(out: &mut Vec<u8>, table: &[String]) {
    out.extend_from_slice(&(table.len() as u64).to_le_bytes());
    for name in table {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
}

fn encode_entry(entry: &ParsedEntry) -> Result<(u8, String), SnapshotError> {
    let (kind, value) = match &entry.kind {
        EntryKind::Name(pattern) => match pattern {
            DomainPattern::Exact(name) => (0u8, name.as_str().to_string()),
            DomainPattern::Subdomains(base) => (1u8, base.as_str().to_string()),
            DomainPattern::ApexAndSubdomains(base) => (2u8, base.as_str().to_string()),
        },
        EntryKind::Url(_) => (3u8, entry.source_text.clone()),
        EntryKind::Cidr(_) => (4u8, entry.source_text.clone()),
    };
    if value.len() > MAX_VALUE_BYTES {
        return Err(SnapshotError::ValueTooLong(value.len()));
    }
    Ok((kind, value))
}

fn sha256(bytes: &[u8]) -> [u8; SHA256_LEN] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Load snapshot bytes back to parsed entries, verifying magic,
/// version, bounds, digest, and every value. Any failure rejects the
/// whole snapshot: matching must never run on a half-read list.
pub fn load(bytes: &[u8]) -> Result<Vec<ParsedEntry>, SnapshotError> {
    if bytes.len() as u64 > super::matcher::MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::TooLarge(bytes.len() as u64));
    }
    if bytes.len() < SHA256_LEN {
        return Err(SnapshotError::Truncated);
    }
    let (body, digest) = bytes.split_at(bytes.len() - SHA256_LEN);
    let mut reader = Reader { bytes: body, at: 0 };
    let mut magic = [0u8; 4];
    reader.take(&mut magic)?;
    if magic != SNAPSHOT_MAGIC {
        return Err(SnapshotError::BadMagic);
    }
    let version = reader.u32()?;
    if version != SNAPSHOT_VERSION {
        return Err(SnapshotError::BadVersion(version));
    }
    let categories = reader.table()?;
    if categories.len() > MAX_CATEGORIES {
        return Err(SnapshotError::TooManyCategories(categories.len()));
    }
    let sources = reader.table()?;
    let entry_count = reader.u64()? as usize;
    let mut entries = Vec::with_capacity(entry_count.min(1024));
    for _ in 0..entry_count {
        let kind = reader.u8()?;
        let value = reader.string()?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(SnapshotError::ValueTooLong(value.len()));
        }
        let kind = match kind {
            0 => EntryKind::Name(DomainPattern::Exact(
                normalize_name(&value).map_err(|_| SnapshotError::BadValue(value.clone()))?,
            )),
            1 => EntryKind::Name(DomainPattern::Subdomains(
                normalize_name(&value).map_err(|_| SnapshotError::BadValue(value.clone()))?,
            )),
            2 => EntryKind::Name(DomainPattern::ApexAndSubdomains(
                normalize_name(&value).map_err(|_| SnapshotError::BadValue(value.clone()))?,
            )),
            3 => EntryKind::Url(
                UrlPattern::parse(&value).map_err(|_| SnapshotError::BadValue(value.clone()))?,
            ),
            4 => EntryKind::Cidr(
                CidrRule::parse(&value).map_err(|_| SnapshotError::BadValue(value.clone()))?,
            ),
            other => return Err(SnapshotError::BadKind(other)),
        };
        let ncat = reader.u32()? as usize;
        let mut entry_cats = Vec::with_capacity(ncat.min(64));
        for _ in 0..ncat {
            let position = reader.u32()? as usize;
            entry_cats.push(
                categories
                    .get(position)
                    .cloned()
                    .ok_or(SnapshotError::BadCategory(position as u32))?,
            );
        }
        let source_at = reader.u32()?;
        let source = if source_at == NONE_SOURCE {
            None
        } else {
            Some(
                sources
                    .get(source_at as usize)
                    .cloned()
                    .ok_or(SnapshotError::BadSource(source_at))?,
            )
        };
        entries.push(ParsedEntry {
            kind,
            source_text: value,
            categories: entry_cats,
            source,
            expires_at: None,
        });
    }
    let expiry_count = reader.u64()? as usize;
    for _ in 0..expiry_count {
        let index = reader.u64()? as usize;
        let until = reader.u64()?;
        let entry = entries
            .get_mut(index)
            .ok_or(SnapshotError::BadExpiry(index as u64))?;
        entry.expires_at = Some(format_rfc3339(until));
    }
    if reader.at != body.len() {
        return Err(SnapshotError::Truncated);
    }
    if sha256(body).as_slice() != digest {
        return Err(SnapshotError::BadDigest);
    }
    Ok(entries)
}

fn format_rfc3339(until: u64) -> String {
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_opt(until as i64, 0)
        .single()
        .map(|when| when.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, out: &mut [u8]) -> Result<(), SnapshotError> {
        if self.at + out.len() > self.bytes.len() {
            return Err(SnapshotError::Truncated);
        }
        out.copy_from_slice(&self.bytes[self.at..self.at + out.len()]);
        self.at += out.len();
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, SnapshotError> {
        let mut buf = [0u8; 1];
        self.take(&mut buf)?;
        Ok(buf[0])
    }

    fn u32(&mut self) -> Result<u32, SnapshotError> {
        let mut buf = [0u8; 4];
        self.take(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn u64(&mut self) -> Result<u64, SnapshotError> {
        let mut buf = [0u8; 8];
        self.take(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn string(&mut self) -> Result<String, SnapshotError> {
        let len = self.u32()? as usize;
        if len > MAX_VALUE_BYTES + 1024 || self.at + len > self.bytes.len() {
            return Err(SnapshotError::Truncated);
        }
        let text = std::str::from_utf8(&self.bytes[self.at..self.at + len])
            .map_err(|_| SnapshotError::Truncated)?;
        self.at += len;
        Ok(text.to_string())
    }

    fn table(&mut self) -> Result<Vec<String>, SnapshotError> {
        let count = self.u64()? as usize;
        let mut table = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            table.push(self.string()?);
        }
        Ok(table)
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse::{parse, ListFormat};
    use super::*;

    fn entries() -> Vec<ParsedEntry> {
        let mut all = parse(ListFormat::Plain, "exact.test\n", true)
            .expect("parses")
            .entries;
        all.extend(
            parse(ListFormat::Wildcard, "**.wild.test\n", true)
                .expect("parses")
                .entries,
        );
        all.extend(
            parse(ListFormat::Url, "https://example.com/a/**\n", true)
                .expect("parses")
                .entries,
        );
        all.extend(
            parse(ListFormat::Cidr, "10.0.0.0/8\n", true)
                .expect("parses")
                .entries,
        );
        let mut annotated = parse(
            ListFormat::Json,
            r#"[{"domain": "cat.test", "category": "ads", "source": "feed",
                 "expires_at": "2030-01-01T00:00:00Z"}]"#,
            true,
        )
        .expect("parses")
        .entries;
        all.append(&mut annotated);
        all
    }

    #[test]
    fn round_trip_preserves_entries_annotations_and_expiry() {
        let entries = entries();
        let bytes = save(&entries).expect("saves");
        let back = load(&bytes).expect("loads");
        assert_eq!(back.len(), entries.len());
        for (original, loaded) in entries.iter().zip(back.iter()) {
            assert_eq!(loaded.kind, original.kind);
            assert_eq!(loaded.categories, original.categories);
            assert_eq!(loaded.source, original.source);
        }
        let dated = back
            .iter()
            .find(|entry| {
                matches!(&entry.kind, EntryKind::Name(pattern)
                    if pattern.base().as_str() == "cat.test")
            })
            .expect("dated entry");
        assert_eq!(dated.expires_at.as_deref(), Some("2030-01-01T00:00:00Z"));
    }

    #[test]
    fn round_trip_preserves_matching() {
        use super::super::super::name::normalize_name;
        use super::super::matcher::Snapshot;
        let entries = entries();
        let before = Snapshot::build(&entries).expect("builds");
        let bytes = save(&entries).expect("saves");
        let loaded = load(&bytes).expect("loads");
        let after = Snapshot::build(&loaded).expect("rebuilds");
        for name in [
            "exact.test",
            "a.wild.test",
            "wild.test",
            "cat.test",
            "absent.test",
        ] {
            let normalized = normalize_name(name).unwrap();
            assert_eq!(
                before.matches_name(&normalized, None),
                after.matches_name(&normalized, None),
                "{name}"
            );
        }
        assert_eq!(
            before.matches_ip("10.9.9.9".parse().unwrap(), None),
            after.matches_ip("10.9.9.9".parse().unwrap(), None)
        );
    }

    #[test]
    fn tampering_truncation_and_versions_reject() {
        let bytes = save(&entries()).expect("saves");
        // Flipped digest byte: digest mismatch.
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert_eq!(load(&tampered), Err(SnapshotError::BadDigest));
        // Flipped body byte: rejected one way or another, never loaded.
        let mut tampered = bytes.clone();
        tampered[40] ^= 0xff;
        assert!(load(&tampered).is_err());
        // Truncation (a cut feed): rejected.
        assert!(load(&bytes[..bytes.len() / 2]).is_err());
        assert!(load(&[]).is_err());
        // Bad magic and bad version: rejected.
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(load(&magic), Err(SnapshotError::BadMagic));
        let mut version = bytes.clone();
        version[4] = 0x7f;
        assert!(matches!(load(&version), Err(SnapshotError::BadVersion(_))));
        // Trailing garbage past the digest: rejected.
        let mut trailed = bytes.clone();
        trailed.push(0x00);
        assert!(load(&trailed).is_err());
    }
}
