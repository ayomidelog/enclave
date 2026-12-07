//! New-model policy apply end to end, one test per phase.
//!
//! Fully hermetic: no internet needed. Each phase boots its own
//! daemon, sandbox, and fake origins through the shared fixture,
//! and phases serialize on the fixture lock because the origins
//! bind fixed test-net addresses.

mod ceilings;
mod cli;
mod cloak;
mod core;
mod crash;
mod create;
mod doh;
mod feeds;
mod ingress;
mod learn;
mod lists;
mod monitor;
mod presets;
mod profiles;
mod recovery;
mod spoof;
mod surgery;
mod t3;
mod t4;
mod tls;
