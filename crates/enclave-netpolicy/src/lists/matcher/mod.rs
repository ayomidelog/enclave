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
mod bloom;
mod error;
mod snapshot;
mod store;
mod support;

pub(super) use bloom::{fnv1a64, Bloom};
pub use error::BuildError;
pub use snapshot::Snapshot;
pub(super) use snapshot::{CidrV4Nets, CidrV6Nets};
pub use store::SnapshotStore;
pub(super) use support::{
    min_expiry, note_keyed_expiry, now_unix, push_cidr, split_reference, suffix_probes,
};

pub const MAX_CATEGORIES: usize = 64;

/// File-size cap enforced by the snapshot loader (see `snapshot`).
pub const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

/// Target bloom false-positive rate; 16 bits per entry lands ≈0.04%.
const BLOOM_BITS_PER_ENTRY: usize = 16;

#[cfg(test)]
mod tests;
