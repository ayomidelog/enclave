//! Compiled list matching (PRD 13.4).
//!
//! Snapshots answer "is this name/URL/IP listed" in microseconds from
//! immutable, shareable structures: a bloom pre-filter, an exact
//! fingerprint set, a suffix table for wildcard bases (the sorted
//! equivalent of the PRD's reverse-label trie: same prefix/suffix
//! queries, no per-node overhead), per-entry category masks, and
//! indexed CIDR/URL tables. Snapshots serialize to a versioned,
//! digest-trailed file (§`snapshot`) that rebuilds indexes on load,
//! so a corrupt file fails closed instead of matching wrong.

pub mod matcher;
pub mod parse;
pub mod snapshot;

pub use matcher::{Snapshot, SnapshotStore};
pub use parse::{EntryKind, ListFormat, ParseError, ParseStats, ParsedEntry, ParsedList};
