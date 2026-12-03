//! Scriptable mock daemon for SDK tests that need no privileges.
//!
//! `enclave-testd serve` answers the v1 protocol from a JSON scenario: each
//! route matches a method plus an exact path or a path prefix and replies
//! with a canned envelope, optionally after a delay or with a connection
//! fault. Frame-stream routes emit scripted frames with gaps, duplicates,
//! or truncation to exercise client decoders.

mod proxy;
mod replay;
mod scenario;
mod server;

pub use proxy::{record, TraceEvent};
pub use replay::replay;
pub use scenario::{Route, Scenario};
pub use server::serve;
